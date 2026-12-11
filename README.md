# Analizador de tráfico de red (Network Sniffer)

**Proyecto 3 de Redes de Computadoras**
Instituto Politécnico Nacional, Escuela Superior de Cómputo

Analizador de tráfico de red con interfaz gráfica, desarrollado en Python con Scapy y Tkinter. Captura paquetes en tiempo real, los analiza por capas (Ethernet, IPv4, TCP/UDP/ICMP y aplicación), permite filtrarlos con BPF y guardarlos en formato PCAP para analizarlos después en Wireshark.

## Integrantes

- Aguilar Avendaño Erendil 
- Tellez Casab Carlos Gabriel 
- Trejo Azcárraga Johan Jacob

**Video de demostración:** https://youtu.be/f1_BUEPr3DM

## Características

- Selección de la interfaz de red desde la interfaz gráfica.
- Captura en tiempo real con botones **Iniciar** y **Detener**.
- Captura en segundo plano, de modo que la interfaz no se congela mientras se reciben paquetes. 
- Tabla de paquetes con: número, tiempo, MAC origen/destino, IP origen/destino, protocolo, puertos origen/destino y longitud.
- Panel de detalles por capa al seleccionar un paquete:
  - Ethernet
  - IPv4
  - TCP, UDP o ICMP
  - DNS o HTTP
- Panel de payload en hexadecimal y ASCII.
- Filtros BPF predefinidos (botones rápidos) y campo para escribir un filtro propio.
- Identificación de consultas y respuestas DNS, peticiones HTTP sin cifrar y conexiones HTTPS/TLS (sin descifrar el contenido).
- Botón **Guardar PCAP** para almacenar la captura.
- Indicador de estado y contador de paquetes.

## Requisitos

- Python 3.
- Scapy.
- Tkinter (incluido con Python en Windows y macOS; en algunas distribuciones de Linux se instala aparte).
- Permisos de administrador (necesarios para capturar paquetes).
- **Windows:** [Npcap](https://npcap.com/) instalado.
- **Opcional:** [Wireshark](https://www.wireshark.org/) para validar los archivos PCAP.

## Instalación

1. Clona el repositorio:

   ```bash
   git clone https://github.com/EreAguilaReal/Analizador-trafico-red
   cd Analizador-trafico-red
   ```

2. Instala las dependencias:

   ```bash
   pip install scapy
   ```

   En Linux, si falta Tkinter:

   ```bash
   sudo apt install python3-tk
   ```

3. En Windows, instala Npcap antes de ejecutar el programa (marca la opción de modo compatible con WinPcap si el instalador la ofrece).

## Ejecución

El programa principal es `Visual.py`. Debe ejecutarse con privilegios de administrador.

**Windows:** abre CMD o PowerShell con clic derecho → "Ejecutar como administrador" y ejecuta:

```bash
python Visual.py
```

**Linux y macOS:**

```bash
sudo python3 Visual.py
```

## Uso

1. Elige la **interfaz de red** (normalmente la que dice Wi-Fi, Ethernet, `en0` o similar).
2. Escribe un **filtro BPF** o usa uno de los botones rápidos. Si lo dejas vacío, captura todo el tráfico.
3. Presiona **Iniciar** y genera tráfico.
4. Presiona **Detener** para finalizar la captura.
5. Haz doble clic en un paquete para ver sus detalles por capa y su payload.
6. Presiona **Guardar PCAP** para almacenar la captura.

### Filtros BPF incluidos

| Filtro | Expresión BPF | Función |
|---|---|---|
| HTTP | `tcp port 80` | Tráfico TCP en el puerto 80 |
| HTTPS | `tcp port 443` | Tráfico TCP en el puerto 443 |
| DNS | `udp port 53` | Consultas y respuestas DNS sobre UDP |
| ICMP | `icmp` | Mensajes ICMP |
| TCP | `tcp` | Paquetes TCP |
| UDP | `udp` | Paquetes UDP |
| IP específica | `host 192.168.1.10` | Tráfico relacionado con una IP |
| Red específica | `net 192.168.1.0/24` | Tráfico de una red |
| Puerto específico | `port 443` | Tráfico relacionado con un puerto |

Las direcciones IP son ejemplos y deben sustituirse por las de la red en uso.

## Pruebas realizadas

| No. | Prueba | Resultado |
|---|---|---|
| 1 | Captura general | Paquetes de diferentes protocolos |
| 2 | Filtro TCP | Solo tráfico TCP |
| 3 | Filtro UDP | Solo tráfico UDP |
| 4 | Filtro ICMP | Solicitudes (tipo 8) y respuestas (tipo 0) |
| 5 | Filtro DNS | Dominios consultados y respuestas |
| 6 | Filtro HTTP | Peticiones HTTP sin cifrar |
| 7 | Filtro por IP | Tráfico de una dirección específica |
| 8 | Análisis de payload | Datos en hexadecimal y ASCII |
| 9 | Guardar PCAP | Archivo generado |
| 10 | Validación en Wireshark | El archivo se abre y coincide con lo mostrado por el programa |
| 11 | Interfaz gráfica | Iniciar y detener sin bloquear la aplicación |

## Estructura del proyecto

```
Analizador-trafico-red/
├── README.md
├── .gitignore
├── requirements.txt          # scapy
├── sniffer.py                # Programa base entregado por el profesor
├── captura.py                # Módulo 1: captura de paquetes
├── filtros.py                # Módulo 2: filtros BPF
├── aplicacion.py             # Módulo 3: DNS y HTTP (capa de aplicación)
├── pcap_utils.py             # Módulo 4: guardado de archivos PCAP
└── Visual.py                 # Módulo 5: interfaz gráfica (Tkinter)
```

## Notas

- La captura de tráfico en una red conmutada (switch) solo muestra el tráfico que llega a la interfaz del equipo, salvo que se configure un puerto espejo.
- El contenido de HTTPS no se descifra: solo se identifica la conexión (IPs, puertos y el handshake TLS).
- Si no aparece ningún paquete, revisa que la interfaz seleccionada sea la correcta y que el programa se ejecute con permisos de administrador.
