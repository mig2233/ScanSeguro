"""Gera relatórios em HTML e TXT."""
import html

COR = {"ok": "#1a7f37", "aviso": "#9a6700", "erro": "#cf222e", "info": "#57606a"}
ROTULO = {"ok": "OK", "aviso": "AVISO", "erro": "ERRO", "info": "INFO"}
AVISO_FINAL = ("Análise passiva e não destrutiva. Achados de CVE são buscas por palavra-chave e exigem "
               "verificação manual. A nota é indicativa e não substitui uma auditoria de segurança.")


def _cab(r):
    return (f"Site: {r['url']}\nInício: {r['inicio']}   Fim: {r['fim']}\n"
            f"Autorização confirmada pelo operador em: {r['autorizado_em']}\n"
            f"Nota indicativa: {r['nota']}/100\n")


def txt(r):
    linhas = ["RELATÓRIO DE ANÁLISE - ScanSeguro", "=" * 60, _cab(r)]
    for titulo, itens in r["secoes"]:
        linhas += ["", titulo.upper(), "-" * len(titulo)]
        linhas += [f"[{ROTULO[n]}] {t}" for n, t in itens]
    linhas += ["", "-" * 60, AVISO_FINAL]
    return "\n".join(linhas) + "\n"


def html_(r):
    secs = ""
    for titulo, itens in r["secoes"]:
        lis = "".join(f'<li><b style="color:{COR[n]}">{ROTULO[n]}</b> {html.escape(t)}</li>'
                      for n, t in itens)
        secs += f"<h2>{html.escape(titulo)}</h2><ul>{lis}</ul>"
    cab = html.escape(_cab(r)).replace("\n", "<br>")
    return f"""<!doctype html>
<html lang="pt-BR"><head><meta charset="utf-8"><title>Relatório - {html.escape(r['host'])}</title>
<style>body{{font-family:Segoe UI,Arial,sans-serif;max-width:900px;margin:2em auto;padding:0 1em;color:#24292f}}
h2{{border-bottom:1px solid #d0d7de;padding-bottom:.2em;margin-top:1.5em}}li{{margin:.35em 0}}</style>
</head><body><h1>Relatório de análise</h1><p>{cab}</p>{secs}
<p><small>{html.escape(AVISO_FINAL)}</small></p></body></html>"""


def salvar(r, caminho_base):
    with open(caminho_base + ".html", "w", encoding="utf-8") as f:
        f.write(html_(r))
    with open(caminho_base + ".txt", "w", encoding="utf-8") as f:
        f.write(txt(r))
