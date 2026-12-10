import time
import queue
from captura import Capturador, listar_interfaces

print("Interfaces:", listar_interfaces())

cap = Capturador()
cap.iniciar("en0", "icmp")      # cambia en0 si tu Wi-Fi es otra
print("Capturando 15 segundos... haz el ping en otra terminal")

fin = time.time() + 15
while time.time() < fin:
    try:
        f = cap.cola.get(timeout=1)
        print(f["numero"], f["tiempo"], f["ip_origen"], "->", f["ip_destino"],
              f["protocolo"], f["longitud"], "bytes")
    except queue.Empty:
        pass

cap.detener()
print("Guardando...")
cap.guardar("prueba.pcap")
print("Listo: prueba.pcap")