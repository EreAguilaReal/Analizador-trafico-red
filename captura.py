# captura.py
import atexit
import os
import queue
import re
import shutil
import tempfile
import time
from collections import deque
from datetime import datetime

from scapy.all import (
    AsyncSniffer, PcapWriter, get_if_list,
    Ether, IP, IPv6, ARP, TCP, UDP, ICMP, Raw,
)
from scapy.layers.dns import DNS, DNSQR

MAX_EN_MEMORIA = 5000   # solo los últimos N paquetes quedan en RAM
PUERTOS_HTTP = (80, 8080)

_RE_PETICION = re.compile(r"^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT) (\S+) HTTP/1\.[01]")
_RE_RESPUESTA = re.compile(r"^HTTP/1\.[01] (\d{3}) ?(.*)")
_RE_HOST = re.compile(r"^Host:\s*(\S+)", re.IGNORECASE | re.MULTILINE)


class ErrorCaptura(Exception):
    """Error con mensaje listo para mostrarse al usuario (messagebox)."""


def listar_interfaces():
    return get_if_list()


# ---------------------------------------------------------------- Capa de aplicación
def _nombre_dns(qname):
    if isinstance(qname, bytes):
        qname = qname.decode("utf-8", errors="replace")
    return qname.rstrip(".")


def extraer_dns(paquete):
    """Devuelve texto de la consulta/respuesta DNS o '' si no es DNS."""
    if not (paquete.haslayer(DNS) and paquete.haslayer(DNSQR)):
        return ""
    dns = paquete[DNS]
    dominio = _nombre_dns(paquete[DNSQR].qname)
    if dns.qr == 0:
        return f"Consulta DNS: {dominio}"

    ips = []
    try:
        for i in range(dns.ancount):
            dato = dns.an[i].rdata
            if isinstance(dato, bytes):
                dato = dato.decode("utf-8", errors="replace").rstrip(".")
            ips.append(str(dato))
    except Exception:
        pass
    resp = f"Respuesta DNS: {dominio}"
    return f"{resp} -> {', '.join(ips)}" if ips else resp


def extraer_http(paquete):
    """Devuelve texto de la petición/respuesta HTTP (sin cifrar) o '' si no aplica."""
    if not (paquete.haslayer(TCP) and paquete.haslayer(Raw)):
        return ""
    tcp = paquete[TCP]
    if tcp.sport not in PUERTOS_HTTP and tcp.dport not in PUERTOS_HTTP:
        return ""
    texto = bytes(paquete[Raw].load).decode("latin-1", errors="replace")
    primera = texto.split("\r\n", 1)[0]

    m = _RE_PETICION.match(primera)
    if m:
        host = _RE_HOST.search(texto)
        destino = f"{host.group(1)}{m.group(2)}" if host else m.group(2)
        return f"HTTP {m.group(1)} {destino}"
    m = _RE_RESPUESTA.match(primera)
    if m:
        return f"HTTP respuesta {m.group(1)} {m.group(2)}".strip()
    return ""


def detectar_info(paquete):
    """Resumen en una línea para la columna 'info' de la tabla."""
    texto = extraer_dns(paquete) or extraer_http(paquete)
    if texto:
        return texto
    if paquete.haslayer(TCP):
        t = paquete[TCP]
        if 443 in (t.sport, t.dport):
            return "HTTPS/TLS (cifrado)"
        return f"{t.sport} -> {t.dport} [{t.flags}]"
    if paquete.haslayer(ICMP):
        return f"ICMP tipo {paquete[ICMP].type} código {paquete[ICMP].code}"
    return ""


# ---------------------------------------------------------------- Paquete -> dict
def paquete_a_dict(numero, paquete):
    d = {
        "numero": numero,
        "tiempo": datetime.fromtimestamp(float(paquete.time)).strftime("%H:%M:%S.%f")[:-3],
        "mac_origen": paquete[Ether].src if paquete.haslayer(Ether) else "",
        "mac_destino": paquete[Ether].dst if paquete.haslayer(Ether) else "",
        "ip_origen": "", "ip_destino": "",
        "protocolo": "Otro",
        "puerto_origen": "", "puerto_destino": "",
        "longitud": len(paquete),
        "info": "",
        "paquete": paquete,   # el objeto completo, para detalles y payload
    }

    if paquete.haslayer(IP):
        d["ip_origen"] = paquete[IP].src
        d["ip_destino"] = paquete[IP].dst
    elif paquete.haslayer(IPv6):
        d["ip_origen"] = paquete[IPv6].src
        d["ip_destino"] = paquete[IPv6].dst
    elif paquete.haslayer(ARP):
        arp = paquete[ARP]
        d["protocolo"] = "ARP"
        d["ip_origen"] = arp.psrc
        d["ip_destino"] = arp.pdst
        d["info"] = (f"¿Quién tiene {arp.pdst}? Dile a {arp.psrc}" if arp.op == 1
                     else f"{arp.psrc} está en {arp.hwsrc}")
        return d

    if d["ip_origen"]:
        if paquete.haslayer(TCP):
            d["protocolo"] = "TCP"
            d["puerto_origen"] = paquete[TCP].sport
            d["puerto_destino"] = paquete[TCP].dport
        elif paquete.haslayer(UDP):
            d["protocolo"] = "UDP"
            d["puerto_origen"] = paquete[UDP].sport
            d["puerto_destino"] = paquete[UDP].dport
        elif paquete.haslayer(ICMP):
            d["protocolo"] = "ICMP"
        elif paquete.haslayer(IPv6) and paquete[IPv6].nh == 58:
            d["protocolo"] = "ICMPv6"
        d["info"] = detectar_info(paquete)
    return d


# ---------------------------------------------------------------- Capturador
class Capturador:
    def __init__(self):
        self.cola = queue.Queue()
        self.recientes = {}                 # numero -> paquete (para detalles/payload)
        self._orden = deque()               # para saber cuál borrar
        self._sniffer = None
        self._contador = 0
        self._writer = None
        self.ruta_temporal = None
        atexit.register(self.limpiar)       # borra el pcap temporal al cerrar el programa

    @property
    def total(self):
        """Total de paquetes capturados (útil para el contador de la interfaz)."""
        return self._contador

    @property
    def capturando(self):
        """True si el sniffer está activo (útil para el indicador de estado)."""
        return bool(self._sniffer and self._sniffer.running)

    def _procesar(self, paquete):
        self._contador += 1
        n = self._contador

        # 1) A disco: TODOS los paquetes
        if self._writer:
            self._writer.write(paquete)

        # 2) A RAM: solo los últimos MAX_EN_MEMORIA, para ver detalles
        self.recientes[n] = paquete
        self._orden.append(n)
        if len(self._orden) > MAX_EN_MEMORIA:
            self.recientes.pop(self._orden.popleft(), None)

        # 3) A la interfaz: dict ligero, sin el objeto paquete
        fila = paquete_a_dict(n, paquete)
        fila.pop("paquete", None)
        self.cola.put(fila)

    def iniciar(self, interfaz, filtro_bpf=None):
        """Inicia la captura. Lanza ErrorCaptura con un mensaje claro si falla."""
        self.limpiar()
        self._contador = 0
        self.recientes.clear()
        self._orden.clear()

        fd, self.ruta_temporal = tempfile.mkstemp(suffix=".pcap")
        os.close(fd)
        self._writer = PcapWriter(self.ruta_temporal, sync=True)  # sync = escribe de inmediato

        sniffer = AsyncSniffer(
            iface=interfaz,
            filter=filtro_bpf or None,
            prn=self._procesar,
            store=False,
        )
        try:
            sniffer.start()
            # Los errores (filtro mal escrito, falta de permisos) ocurren en el hilo:
            # esperamos un momento a que el sniffer arranque o falle.
            limite = time.time() + 2
            while time.time() < limite and not sniffer.running and sniffer.exception is None:
                time.sleep(0.05)
            time.sleep(0.4)   # el error del filtro puede llegar justo después de running=True
            if sniffer.exception is not None:
                raise sniffer.exception
        except Exception as e:
            self._cerrar_writer()
            self.limpiar()
            raise ErrorCaptura(self._mensaje_error(e, filtro_bpf)) from e

        self._sniffer = sniffer

    @staticmethod
    def _mensaje_error(e, filtro):
        texto = str(e).lower()
        if isinstance(e, PermissionError) or "permission" in texto or "access is denied" in texto:
            return ("Permisos insuficientes. Ejecuta el programa como Administrador "
                    "(Windows) o con sudo (Linux/Mac).")
        if any(p in texto for p in ("libpcap", "npcap", "winpcap", "no such device", "adapter")):
            return ("No se pudo abrir la interfaz de captura. Verifica que Npcap (Windows) "
                    f"o libpcap (Linux/Mac) estén instalados y que la interfaz exista.\n\nDetalle: {e}")
        if any(p in texto for p in ("filter", "syntax", "bpf", "expression")):
            return f"El filtro BPF no es válido: «{filtro}».\n\nDetalle: {e}"
        return f"No se pudo iniciar la captura.\n\nDetalle: {e}"

    def _cerrar_writer(self):
        if self._writer:
            try:
                self._writer.close()
            except Exception:
                pass
            self._writer = None

    def detener(self):
        if self._sniffer and self._sniffer.running:
            self._sniffer.stop()
        self._cerrar_writer()

    def guardar(self, ruta_destino):
        """Copia el pcap temporal al destino. No usa RAM."""
        if self.ruta_temporal and os.path.exists(self.ruta_temporal):
            shutil.copyfile(self.ruta_temporal, ruta_destino)
            return True
        return False

    def limpiar(self):
        """Borra el pcap temporal (se llama al iniciar otra captura y al salir)."""
        self._cerrar_writer()
        if self.ruta_temporal and os.path.exists(self.ruta_temporal):
            try:
                os.remove(self.ruta_temporal)
            except OSError:
                pass
        self.ruta_temporal = None