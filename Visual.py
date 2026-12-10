import queue
import tkinter as tk
from tkinter import scrolledtext, ttk, filedialog, messagebox

from scapy.all import conf

from captura import Capturador, listar_interfaces, ErrorCaptura, detectar_info

PUERTOS_APP = {
    20: "FTP-Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    53: "DNS",
    67: "DHCP",
    68: "DHCP",
    80: "HTTP",
    443: "HTTPS / TLS",
}

atajos_filtro = [
    ("Todos", ""),
    ("TCP", "tcp"),
    ("UDP", "udp"),
    ("ICMP", "icmp"),
    ("DNS (53)", "udp port 53"),
    ("HTTP (80)", "tcp port 80"),
    ("HTTPS (443)", "tcp port 443"),
]

cap = Capturador()
_after_id = None


def obtener_mapa_interfaces():
    mapa = {}
    for ifac_name, iface_obj in conf.ifaces.items():
        nombre_visible = getattr(iface_obj, "name", "") or str(ifac_name)
        desc = getattr(iface_obj, "description", "")
        etiqueta = f"{nombre_visible} ({desc})" if desc and desc != nombre_visible else nombre_visible
        # Evita etiquetas duplicadas si dos entradas comparten nombre
        if etiqueta in mapa:
            etiqueta = f"{etiqueta} [{ifac_name}]"
        mapa[etiqueta] = iface_obj
    if not mapa:
        for iface in listar_interfaces():
            mapa[str(iface)] = iface
    return mapa


def formatear_fila(f):
    def extremo(ip, puerto):
        if puerto:
            return f"[{ip}]:{puerto}" if ":" in ip else f"{ip}:{puerto}"
        return ip

    origen = extremo(f["ip_origen"], f["puerto_origen"])
    destino = extremo(f["ip_destino"], f["puerto_destino"])
    info = f" | {f['info']}" if f.get("info") else ""
    return (
        f"#{f['numero']} [{f['tiempo']}] {f['protocolo']} | "
        f"{f['mac_origen']} -> {f['mac_destino']} | "
        f"{origen} -> {destino} ({f['longitud']} B){info}\n"
    )


def determinar_tag(f):
    ip_dst = (f.get("ip_destino") or "").strip()
    mac_dst = (f.get("mac_destino") or "").lower().strip()
    proto = (f.get("protocolo") or "").upper()

    es_broadcast = (
        mac_dst == "ff:ff:ff:ff:ff:ff"
        or ip_dst == "255.255.255.255"
        or ip_dst.endswith(".255")
    )
    if es_broadcast:
        return "tag_broadcast"
    if "TCP" in proto:
        return "tag_tcp"
    if "UDP" in proto:
        return "tag_udp"
    return "tag_normal"


def actualizar_estado(capturando):
    if capturando:
        Estado.configure(text="Estado: CAPTURANDO", fg="#15803D")
    else:
        Estado.configure(text="Estado: Detenido", fg="#B91C1C")
    Contador.configure(text=f"Paquetes capturados: {cap.total}")


def leer_cola():
    global _after_id
    lineas = []
    try:
        while True:
            fila = cap.cola.get_nowait()
            lineas.append((formatear_fila(fila), determinar_tag(fila)))
    except queue.Empty:
        pass

    if lineas:
        Cuadro.configure(state="normal")
        for linea, tag in lineas:
            Cuadro.insert(tk.END, linea, tag)
        Cuadro.see(tk.END)
        Cuadro.configure(state="disabled")

    Contador.configure(text=f"Paquetes capturados: {cap.total}")

    if cap._sniffer and cap._sniffer.running:
        _after_id = window.after(100, leer_cola)


def detectar_aplicacion(paquete):
    puerto = None
    if paquete.haslayer("TCP"):
        tcp = paquete["TCP"]
        puerto = tcp.dport if tcp.dport in PUERTOS_APP else tcp.sport
    elif paquete.haslayer("UDP"):
        udp = paquete["UDP"]
        puerto = udp.dport if udp.dport in PUERTOS_APP else udp.sport

    if puerto in PUERTOS_APP:
        return f"{PUERTOS_APP[puerto]} (puerto {puerto})"
    if paquete.haslayer("Raw"):
        return "Datos / Payload sin puerto estándar"
    return "No identificada / Solo transporte o control"


def inspeccionar_paquete(numero, paquete):
    lineas = [f"=== PAQUETE #{numero} ===\n"]

    # Capa 2: Ethernet
    if paquete.haslayer("Ether"):
        eth = paquete["Ether"]
        lineas.append("\n[Capa 2 - Ethernet]")
        lineas.append(f"  MAC Origen      : {eth.src}")
        lineas.append(f"  MAC Destino     : {eth.dst}")
        lineas.append(f"  EtherType       : {hex(eth.type)}")

    # Capa 3: Red
    lineas.append("\n[Capa 3 - Red]")
    if paquete.haslayer("IP"):
        ip = paquete["IP"]
        lineas.append("  Protocolo       : IPv4")
        lineas.append(f"  IP Origen       : {ip.src}")
        lineas.append(f"  IP Destino      : {ip.dst}")
        lineas.append(f"  TTL             : {ip.ttl}")
        lineas.append(f"  Longitud Total  : {ip.len} bytes")
        lineas.append(f"  Protocolo ID    : {ip.proto}")
    elif paquete.haslayer("IPv6"):
        ip6 = paquete["IPv6"]
        lineas.append("  Protocolo       : IPv6")
        lineas.append(f"  IP Origen       : {ip6.src}")
        lineas.append(f"  IP Destino      : {ip6.dst}")
        lineas.append(f"  Hop Limit       : {ip6.hlim}")
    elif paquete.haslayer("ARP"):
        arp = paquete["ARP"]
        lineas.append("  Protocolo       : ARP")
        lineas.append(f"  IP Origen       : {arp.psrc} ({arp.hwsrc})")
        lineas.append(f"  IP Destino      : {arp.pdst} ({arp.hwdst})")
    else:
        lineas.append("  Sin cabecera IPv4/IPv6/ARP en este paquete")

    # Capa 4: Transporte / Control
    lineas.append("\n[Capa 4 - Transporte / Control]")
    if paquete.haslayer("TCP"):
        tcp = paquete["TCP"]
        lineas.append("  Protocolo       : TCP")
        lineas.append(f"  Puerto Origen   : {tcp.sport}")
        lineas.append(f"  Puerto Destino  : {tcp.dport}")
        lineas.append(f"  Secuencia (Seq) : {tcp.seq}")
        lineas.append(f"  Acuse (Ack)     : {tcp.ack}")
        lineas.append(f"  Banderas (Flags): {tcp.flags}")
    elif paquete.haslayer("UDP"):
        udp = paquete["UDP"]
        lineas.append("  Protocolo       : UDP")
        lineas.append(f"  Puerto Origen   : {udp.sport}")
        lineas.append(f"  Puerto Destino  : {udp.dport}")
        lineas.append(f"  Longitud UDP    : {udp.len} bytes")
    elif paquete.haslayer("ICMP"):
        icmp = paquete["ICMP"]
        lineas.append("  Protocolo       : ICMP")
        lineas.append(f"  Tipo            : {icmp.type}")
        lineas.append(f"  Código          : {icmp.code}")
    else:
        lineas.append("  Protocolo       : Otro / No TCP-UDP-ICMP")

    # Capa 5-7: Aplicación y Payload
    lineas.append("\n[Capa 5-7 - Aplicación y Payload]")
    lineas.append(f"  Servicio / App  : {detectar_aplicacion(paquete)}")
    lineas.append(f"  Información     : {detectar_info(paquete)}")
    if paquete.haslayer("Raw"):
        carga = bytes(paquete["Raw"].load)
        texto_legible = "".join(chr(b) if 32 <= b < 127 else "." for b in carga[:120])
        lineas.append(f"  Longitud Payload: {len(carga)} bytes")
        lineas.append(f"  Vista ASCII     : {texto_legible}")
    else:
        lineas.append("  Longitud Payload: 0 bytes")

    return "\n".join(lineas)


def hexdump(datos):
    lineas = []
    for i in range(0, len(datos), 16):
        trozo = datos[i:i + 16]
        hexa = " ".join(f"{b:02x}" for b in trozo)
        ascii_ = "".join(chr(b) if 32 <= b < 127 else "." for b in trozo)
        lineas.append(f"{i:04x}  {hexa:<47}  {ascii_}")
    return "\n".join(lineas)


def aplicar_filtro(expresion):
    entrada_filtro.delete(0, tk.END)
    if expresion:
        entrada_filtro.insert(0, expresion)


def al_doble_click_paquete(event):
    indice_linea = Cuadro.index(f"@{event.x},{event.y} linestart")
    linea_texto = Cuadro.get(indice_linea, f"{indice_linea} lineend").strip()
    if not linea_texto.startswith("#"):
        return

    parte_num = linea_texto[1:].split(" ", 1)[0]
    if not parte_num.isdigit():
        return

    num = int(parte_num)
    paquete = cap.recientes.get(num)
    detalle_texto = (
        inspeccionar_paquete(num, paquete)
        if paquete is not None
        else f"El paquete #{num} no está en memoria (se conservan los últimos {len(cap.recientes)} paquetes)."
    )

    Detalle.configure(state="normal", height=8)
    Detalle.delete("1.0", tk.END)
    Detalle.insert(tk.END, detalle_texto)
    Detalle.configure(state="disabled")

    Payload.configure(state="normal")
    Payload.delete("1.0", tk.END)
    if paquete is not None:
        Payload.insert(tk.END, hexdump(bytes(paquete)))
    Payload.configure(state="disabled")


# Funciones de botones
def Guardar_Pcap():
    ruta = filedialog.asksaveasfilename(
        title="Guardar captura como PCAP",
        defaultextension=".pcap",
        filetypes=[("Archivos PCAP", "*.pcap"), ("Todos los archivos", "*.*")],
    )
    if not ruta:
        return

    if cap.guardar(ruta):
        messagebox.showinfo("Guardado", f"Captura guardada en:\n{ruta}")
    else:
        messagebox.showwarning(
            "Sin captura",
            "No hay un archivo temporal de captura disponible para guardar.",
        )


def Captura():
    global _after_id
    seleccion = Interfaces.get().strip()
    interfaz = mapa_interfaces.get(seleccion, seleccion)
    filtro = entrada_filtro.get().strip() or None
    if not interfaz:
        return

    Cuadro.configure(state="normal")
    Cuadro.delete("1.0", tk.END)
    Cuadro.configure(state="disabled")

    Detalle.configure(state="normal", height=2)
    Detalle.delete("1.0", tk.END)
    Detalle.configure(state="disabled")

    Payload.configure(state="normal")
    Payload.delete("1.0", tk.END)
    Payload.configure(state="disabled")

    try:
        cap.iniciar(interfaz, filtro)
    except ErrorCaptura as e:
        messagebox.showerror("Error de captura", str(e))
        return

    button.configure(state="disabled")
    button2.configure(state="normal")
    actualizar_estado(True)
    _after_id = window.after(100, leer_cola)


def Parar_C():
    global _after_id
    if _after_id is not None:
        window.after_cancel(_after_id)
        _after_id = None
    cap.detener()
    leer_cola()
    button2.configure(state="disabled")
    button.configure(state="normal")
    actualizar_estado(False)


# ---------------------------------------------------------------- Ventana principal
window = tk.Tk()
window.title("Proyecto 3 - Analizador de trafico de Red")
window.minsize(width=720, height=700)

mapa_interfaces = obtener_mapa_interfaces()

# 1. Interfaz de red
tk.Label(window, text="Interfaz de Red", font=("Arial", 12)).grid(
    column=0, row=0, padx=10, pady=(12, 4), sticky="w"
)

Interfaces = ttk.Combobox(window, width=58, state="readonly")
Interfaces.grid(column=1, row=0, columnspan=2, padx=10, pady=(12, 4), sticky="ew")
Interfaces.configure(values=list(mapa_interfaces.keys()))
if mapa_interfaces:
    Interfaces.current(0)

# 2. Filtro BPF
tk.Label(window, text="Filtro de busqueda", font=("Arial", 12)).grid(
    column=0, row=1, padx=10, pady=4, sticky="w"
)

entrada_filtro = tk.Entry(window, width=60)
entrada_filtro.grid(column=1, row=1, columnspan=2, padx=10, pady=4, sticky="ew")

# 3. Botones de filtros rápidos
fila_filtros = tk.Frame(window)
fila_filtros.grid(column=1, row=2, columnspan=2, padx=10, pady=(0, 6), sticky="w")

for texto_btn, exp_bpf in atajos_filtro:
    tk.Button(
        fila_filtros,
        text=texto_btn,
        command=lambda e=exp_bpf: aplicar_filtro(e),
        font=("Arial", 9),
        padx=6,
        pady=1,
    ).pack(side="left", padx=(0, 6))

# 4. Botones de control
button = tk.Button(window, text="Iniciar Captura", command=Captura)
button.grid(column=1, row=3, padx=6, pady=10, sticky="e")

button2 = tk.Button(window, text="Detener Captura", command=Parar_C, state="disabled")
button2.grid(column=2, row=3, padx=6, pady=10, sticky="w")

button3 = tk.Button(window, text="Guardar PCAP", command=Guardar_Pcap)
button3.grid(column=0, row=3, padx=6, pady=10, sticky="w")

# 5. Lista de paquetes
Cuadro = scrolledtext.ScrolledText(window, bg="white", relief=tk.GROOVE, height=14)
Cuadro.grid(column=0, row=4, columnspan=3, padx=10, pady=(4, 8), sticky="nsew")
Cuadro.tag_configure("tag_tcp", foreground="#0B5ED7")
Cuadro.tag_configure("tag_udp", foreground="#0F766E")
Cuadro.tag_configure(
    "tag_broadcast", foreground="#B45309", font=("TkFixedFont", 9, "bold")
)
Cuadro.tag_configure("tag_normal", foreground="#111111")
Cuadro.configure(state="disabled")
Cuadro.bind("<Double-Button-1>", al_doble_click_paquete)

# 6. Detalle del paquete (doble clic en la lista)
Detalle = scrolledtext.ScrolledText(window, bg="white", relief=tk.GROOVE, height=2)
Detalle.grid(column=0, row=5, columnspan=3, padx=10, pady=(4, 12), sticky="nsew")
Detalle.configure(state="disabled")

# 7. Panel de payload (hex + ASCII)
tk.Label(window, text="Payload (hex y ASCII)", font=("Arial", 10)).grid(
    column=0, row=6, columnspan=3, padx=10, sticky="w"
)
Payload = scrolledtext.ScrolledText(
    window, bg="white", relief=tk.GROOVE, height=8, font=("Consolas", 9)
)
Payload.grid(column=0, row=7, columnspan=3, padx=10, pady=(0, 8), sticky="nsew")
Payload.configure(state="disabled")

# 8. Indicador de estado y contador de paquetes
barra_estado = tk.Frame(window)
barra_estado.grid(column=0, row=8, columnspan=3, padx=10, pady=(0, 10), sticky="ew")
Estado = tk.Label(barra_estado, text="Estado: Detenido", fg="#B91C1C", font=("Arial", 10, "bold"))
Estado.pack(side="left")
Contador = tk.Label(barra_estado, text="Paquetes capturados: 0", font=("Arial", 10))
Contador.pack(side="right")

window.columnconfigure(1, weight=1)
window.rowconfigure(4, weight=3)
window.rowconfigure(5, weight=1)
window.rowconfigure(7, weight=2)

window.mainloop()