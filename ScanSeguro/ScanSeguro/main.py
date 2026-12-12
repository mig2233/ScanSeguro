"""ScanSeguro: interface Tkinter. Só analisa após confirmação explícita de autorização."""
import os
import queue
import threading
import tkinter as tk
import urllib.parse
from datetime import datetime
from tkinter import filedialog, messagebox, ttk

import report
from scanner import Cancelado, analisar


class App(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("ScanSeguro - análise de sites")
        self.geometry("780x580")
        self.minsize(640, 480)
        self.fila = queue.Queue()
        self.cancelar = threading.Event()
        self.resultado = None
        self.autorizado_em = None
        self.rodando = False

        f = ttk.Frame(self, padding=12)
        f.pack(fill="both", expand=True)
        f.columnconfigure(0, weight=1)
        f.rowconfigure(4, weight=1)

        ttk.Label(f, text="Endereço do site (URL). Ex.: https://meusite.com.br").grid(
            row=0, column=0, columnspan=2, sticky="w")
        self.url = tk.StringVar()
        self.entrada = ttk.Entry(f, textvariable=self.url)
        self.entrada.grid(row=1, column=0, sticky="ew", padx=(0, 8), pady=4)
        self.entrada.bind("<Return>", lambda e: self.iniciar())
        self.btn_analisar = ttk.Button(f, text="Analisar", command=self.iniciar)
        self.btn_analisar.grid(row=1, column=1)

        self.barra = ttk.Progressbar(f, maximum=100)
        self.barra.grid(row=2, column=0, columnspan=2, sticky="ew", pady=4)
        self.status = ttk.Label(f, text="Aguardando endereço.")
        self.status.grid(row=3, column=0, columnspan=2, sticky="w")

        self.log_txt = tk.Text(f, height=20, wrap="word", state="disabled")
        self.log_txt.grid(row=4, column=0, columnspan=2, sticky="nsew", pady=4)

        bot = ttk.Frame(f)
        bot.grid(row=5, column=0, columnspan=2, sticky="e", pady=(8, 0))
        self.btn_cancelar = ttk.Button(bot, text="Cancelar análise",
                                       command=self.cancelar_analise, state="disabled")
        self.btn_cancelar.pack(side="left", padx=4)
        self.btn_salvar = ttk.Button(bot, text="Salvar relatório...",
                                     command=self.salvar, state="disabled")
        self.btn_salvar.pack(side="left", padx=4)

        self.after(100, self.processar_fila)

    def logar(self, msg):
        self.log_txt.configure(state="normal")
        self.log_txt.insert("end", f"{datetime.now():%H:%M:%S}  {msg}\n")
        self.log_txt.see("end")
        self.log_txt.configure(state="disabled")

    def iniciar(self):
        if self.rodando:
            return
        bruto = self.url.get().strip()
        p = urllib.parse.urlsplit(bruto if "://" in bruto else "https://" + bruto)
        host = p.hostname
        if not host or "." not in host:
            messagebox.showerror("URL inválida", "Informe um endereço válido, por exemplo: https://meusite.com.br")
            return
        url = f"https://{host}"
        ok = messagebox.askyesno(
            "Confirmação de autorização",
            f"Site que será analisado (página inicial):\n\n{url}\n\n"
            "Você tem autorização explícita para analisar este site?\n"
            "(Somente sites seus ou com permissão por escrito do responsável.)\n\n"
            "Clique em Sim somente se a resposta for sim.")
        if not ok:
            self.logar("Análise não iniciada: autorização não confirmada.")
            return

        self.autorizado_em = datetime.now().strftime("%d/%m/%Y %H:%M:%S")
        self.resultado = None
        self.cancelar.clear()
        self.rodando = True
        self.log_txt.configure(state="normal")
        self.log_txt.delete("1.0", "end")
        self.log_txt.configure(state="disabled")
        self.barra["value"] = 0
        self.btn_analisar.configure(state="disabled")
        self.btn_cancelar.configure(state="normal")
        self.btn_salvar.configure(state="disabled")
        self.logar(f"Autorização confirmada em {self.autorizado_em}. Analisando {url}")
        threading.Thread(target=self.trabalhar, args=(url,), daemon=True).start()

    def trabalhar(self, url):
        try:
            res = analisar(url,
                           log=lambda m: self.fila.put(("log", m)),
                           avanco=lambda f, t: self.fila.put(("prog", (f, t))),
                           cancelado=self.cancelar.is_set)
            self.fila.put(("fim", res))
        except Cancelado:
            self.fila.put(("cancel", None))
        except Exception as e:
            self.fila.put(("erro", f"{type(e).__name__}: {e}"))

    def processar_fila(self):
        try:
            while True:
                tipo, dado = self.fila.get_nowait()
                if tipo == "log":
                    self.logar(dado)
                elif tipo == "prog":
                    fr, texto = dado
                    self.barra["value"] = fr * 100
                    self.status.configure(text=texto)
                elif tipo == "fim":
                    self.concluir(dado)
                elif tipo == "cancel":
                    self.encerrar("Análise cancelada pelo usuário.")
                elif tipo == "erro":
                    self.encerrar(f"Erro: {dado}")
        except queue.Empty:
            pass
        self.after(100, self.processar_fila)

    def concluir(self, res):
        res["autorizado_em"] = self.autorizado_em
        self.resultado = res
        self.barra["value"] = 100
        self.logar("")
        self.logar(f"RESULTADO: nota indicativa {res['nota']}/100")
        for titulo, itens in res["secoes"]:
            for nivel in ("erro", "aviso"):
                for n, t in itens:
                    if n == nivel:
                        self.logar(f"  [{nivel.upper()}] {t}")
        self.encerrar("Análise concluída.")
        self.salvar()

    def encerrar(self, msg):
        self.rodando = False
        self.btn_analisar.configure(state="normal")
        self.btn_cancelar.configure(state="disabled")
        self.btn_salvar.configure(state="normal" if self.resultado else "disabled")
        self.status.configure(text=msg)
        self.logar(msg)

    def cancelar_analise(self):
        self.cancelar.set()
        self.status.configure(text="Cancelando...")

    def salvar(self):
        if not self.resultado:
            return
        nome = self.resultado["host"] + "_" + datetime.now().strftime("%Y%m%d_%H%M")
        caminho = filedialog.asksaveasfilename(
            title="Salvar relatório (gera .html e .txt)", initialfile=nome,
            defaultextension=".html",
            filetypes=[("Relatório HTML", "*.html"), ("Texto", "*.txt")])
        if not caminho:
            return
        base = os.path.splitext(caminho)[0]
        report.salvar(self.resultado, base)
        self.logar(f"Relatório salvo: {base}.html e {base}.txt")
        messagebox.showinfo("Relatório salvo", f"Arquivos criados:\n{base}.html\n{base}.txt")


if __name__ == "__main__":
    App().mainloop()
