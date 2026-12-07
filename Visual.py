from tkinter import *
from tkinter.ttk import *

padSize = 20

def GetInterfaz():
    print("Hola")

#Caracteristicas de la ventana
window = Tk()
window.title("Proyecto 3 - Analizador de trafico de Red")
window.minsize(width=700,height=500)
window.maxsize(width=700,height=500)

#elemenetos visuales

#-Combox con interfaces de red
label2 = Label(text="Interfaz de Red",font=("Arial",14))
label2.grid(column=1,row=0)

Interfaces = Combobox(width=60)
Interfaces.grid(column=2,row=1, pady=(padSize,padSize))

#-input del filtro de red
label2 = Label(text="Filtro de busqueda",font=("Arial",14))
label2.grid(column=1,row=2)

input = Entry(width=60)
input.insert(END,string="Filtro")
input.grid(column=2, row=3, pady=(padSize,padSize))

#-boton de inicio de captura
button = Button(text="Iniciar Captura")
button.grid(column=2,row=5)

#-boton de detener captura
button2 = Button(text="Detener Captura")
button2.grid(column=3,row=5)

#Antes de esto se pone todo lo que se ejecutara para la ventana
window.mainloop()