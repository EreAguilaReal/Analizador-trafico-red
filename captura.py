# captura.py
import queue
from datetime import datetime
from scapy.all import AsyncSniffer, Ether, IP, TCP, UDP, ICMP, get_if_list
import os
import shutil
import tempfile
from collections import deque
from scapy.all import PcapWriter

MAX_EN_MEMORIA = 5000   # solo los últimos N paquetes quedan en RAM

def listar_interfaces():
    return get_if_list()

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
        "paquete": paquete,   # el objeto completo, para detalles y payload
    }
    if paquete.haslayer(IP):
        d["ip_origen"] = paquete[IP].src
        d["ip_destino"] = paquete[IP].dst
        d["protocolo"] = "Otro"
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
    return d

class Capturador:
    def __init__(self):
        self.cola = queue.Queue()
        self.recientes = {}                 # numero -> paquete (para detalles/payload)
        self._orden = deque()               # para saber cuál borrar
        self._sniffer = None
        self._contador = 0
        self._writer = None
        self.ruta_temporal = None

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
        self._contador = 0
        self.recientes.clear()
        self._orden.clear()

        fd, self.ruta_temporal = tempfile.mkstemp(suffix=".pcap")
        os.close(fd)
        self._writer = PcapWriter(self.ruta_temporal, sync=True)  # sync = escribe de inmediato

        self._sniffer = AsyncSniffer(
            iface=interfaz,
            filter=filtro_bpf or None,
            prn=self._procesar,
            store=False,
        )
        self._sniffer.start()

    def detener(self):
        if self._sniffer and self._sniffer.running:
            self._sniffer.stop()
        if self._writer:
            self._writer.close()
            self._writer = None

    def guardar(self, ruta_destino):
        """Copia el pcap temporal al destino. No usa RAM."""
        if self.ruta_temporal and os.path.exists(self.ruta_temporal):
            shutil.copyfile(self.ruta_temporal, ruta_destino)
            return True
        return False
