"""Análise passiva e não destrutiva: só GET/HEAD e consultas DNS, RDAP e NVD."""
import re
import socket
import ssl
import time
import urllib.parse
import urllib.robotparser
from datetime import datetime
from html.parser import HTMLParser

import dns.resolver
import requests

UA = "ScanSeguro/1.0 (analise autorizada pelo responsavel)"
MAX_PAGES = 100
DELAY = 1.0          # segundos entre requisições
TIMEOUT = 10
MAX_EXTERNOS = 30
SEC_HEADERS = {
    "strict-transport-security": "HSTS",
    "content-security-policy": "Content-Security-Policy",
    "x-frame-options": "X-Frame-Options",
    "x-content-type-options": "X-Content-Type-Options",
    "referrer-policy": "Referrer-Policy",
    "permissions-policy": "Permissions-Policy",
}
ETAPAS = [
    "Certificado HTTPS/TLS",
    "Redirecionamento HTTP",
    "Página principal e tecnologias",
    "Links quebrados",
    "Domínio (DNS e registro)",
    "Vulnerabilidades conhecidas (CVE)",
]


class Cancelado(Exception):
    pass


class _Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.links = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            for k, v in attrs:
                if k == "href" and v:
                    self.links.append(v.strip())


def agora():
    return datetime.now().strftime("%d/%m/%Y %H:%M:%S")


def seguro(fn, *args):
    """Uma etapa que falha não derruba as outras."""
    try:
        return fn(*args)
    except Cancelado:
        raise
    except Exception as e:
        return [("erro", f"Falha nesta etapa: {type(e).__name__}: {e}")]


def check_tls(host):
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, 443), timeout=TIMEOUT) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as s:
                cert = s.getpeercert()
                versao = s.version()
    except ssl.SSLCertVerificationError as e:
        return [("erro", f"Certificado inválido: {e.verify_message}")]
    except (OSError, ValueError) as e:
        return [("erro", f"Não foi possível estabelecer TLS na porta 443: {e}")]
    emissor = dict(x[0] for x in cert.get("issuer", ())).get("organizationName", "desconhecido")
    dias = int((ssl.cert_time_to_seconds(cert["notAfter"]) - time.time()) // 86400)
    itens = [("info", f"Emissor: {emissor}")]
    if dias < 0:
        itens.append(("erro", f"Certificado expirado há {-dias} dia(s)"))
    elif dias < 15:
        itens.append(("erro", f"Certificado expira em {dias} dia(s)"))
    elif dias < 30:
        itens.append(("aviso", f"Certificado expira em {dias} dias"))
    else:
        itens.append(("ok", f"Certificado válido por mais {dias} dias"))
    itens.append(("ok" if versao in ("TLSv1.2", "TLSv1.3") else "aviso", f"Protocolo negociado: {versao}"))
    itens.append(("info", "Versões antigas (TLS 1.0/1.1) não são testadas: o cliente moderno as recusa por padrão."))
    return itens


def check_redirect(sess, host):
    try:
        r = sess.get(f"http://{host}/", allow_redirects=False, timeout=TIMEOUT)
    except requests.RequestException as e:
        return [("info", f"HTTP (porta 80) inacessível: {type(e).__name__}")]
    loc = r.headers.get("Location", "")
    if r.status_code in (301, 302, 307, 308) and loc.startswith("https://"):
        return [("ok", "HTTP redireciona para HTTPS")]
    return [("aviso", "HTTP não redireciona para HTTPS")]


def check_headers(r):
    itens = []
    for h, nome in SEC_HEADERS.items():
        if h in r.headers:
            itens.append(("ok", f"{nome} presente"))
        else:
            itens.append(("aviso", f"{nome} ausente"))
    raw = getattr(r.raw, "headers", None)
    cookies = raw.getlist("Set-Cookie") if hasattr(raw, "getlist") else []
    for c in cookies:
        nome = c.split("=", 1)[0].strip()
        falta = [f for f in ("secure", "httponly", "samesite") if f not in c.lower()]
        if falta:
            itens.append(("aviso", f"Cookie '{nome}' sem: {', '.join(falta)}"))
        else:
            itens.append(("ok", f"Cookie '{nome}' com flags completas"))
    if not cookies:
        itens.append(("info", "Nenhum cookie definido na página inicial"))
    return itens


def check_tech(r, versoes):
    """Preenche 'versoes' com (produto, versão) para a busca de CVE."""
    itens = []
    srv = r.headers.get("Server", "")
    if srv:
        itens.append(("aviso" if "/" in srv else "info", f"Servidor informado: {srv}"))
        versoes += re.findall(r"([A-Za-z][\w-]*)/(\d[\d.]*)", srv)
    if "X-Powered-By" in r.headers:
        itens.append(("aviso", f"X-Powered-By expõe tecnologia: {r.headers['X-Powered-By']}"))
    html = r.text
    m = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', html, re.I)
    if m:
        itens.append(("info", f"Gerador declarado: {m.group(1)}"))
        v = re.search(r"([A-Za-z]+)\s+(\d[\d.]*)", m.group(1))
        if v:
            versoes.append((v.group(1), v.group(2)))
    if "wp-content" in html:
        itens.append(("info", "Indício de WordPress (wp-content)"))
    if not itens:
        itens.append(("info", "Nenhuma tecnologia identificada pelos sinais passivos"))
    return itens


def check_links(sess, host, log, cancelado, avanco):
    base = f"https://{host}"
    rp = urllib.robotparser.RobotFileParser()
    try:
        rp.parse(sess.get(f"{base}/robots.txt", timeout=TIMEOUT).text.splitlines())
    except requests.RequestException:
        rp.parse([])
    fila, vistas, quebrados, externos = [base + "/"], set(), [], set()
    while fila and len(vistas) < MAX_PAGES:
        if cancelado():
            raise Cancelado()
        url = fila.pop(0)
        if url in vistas:
            continue
        vistas.add(url)
        if not rp.can_fetch(UA, url):
            continue
        time.sleep(DELAY)
        avanco(len(vistas) / MAX_PAGES)
        log(f"Página {len(vistas)}/{MAX_PAGES}: {url}")
        try:
            r = sess.get(url, timeout=TIMEOUT)
        except requests.RequestException as e:
            quebrados.append((url, type(e).__name__))
            continue
        if r.status_code >= 400:
            quebrados.append((url, str(r.status_code)))
            continue
        if "html" not in r.headers.get("Content-Type", ""):
            continue
        p = _Links()
        p.feed(r.text)
        for href in p.links:
            absoluto = urllib.parse.urljoin(url, href).split("#")[0]
            pr = urllib.parse.urlsplit(absoluto)
            if pr.scheme not in ("http", "https") or not pr.hostname:
                continue
            if pr.hostname == host:
                if absoluto not in vistas and absoluto not in fila:
                    fila.append(absoluto)
            else:
                externos.add(absoluto)
    itens = [("info", f"Páginas internas verificadas: {len(vistas)} (limite: {MAX_PAGES})")]
    if fila:
        itens.append(("info", "Há mais páginas que não foram verificadas por causa do limite"))
    itens.append(("erro" if quebrados else "ok", f"Links internos quebrados: {len(quebrados)}"))
    for u, c in quebrados[:50]:
        itens.append(("erro", f"{c} em {u}"))
    ext_q = []
    ext = sorted(externos)[:MAX_EXTERNOS]
    for u in ext:
        if cancelado():
            raise Cancelado()
        time.sleep(DELAY)
        try:
            s = requests.head(u, timeout=TIMEOUT, allow_redirects=True, headers={"User-Agent": UA})
            if s.status_code in (404, 410) or s.status_code >= 500:
                ext_q.append((u, s.status_code))
        except requests.RequestException:
            pass  # inacessível agora: não conta como quebrado, para evitar falso positivo
    itens.append(("info", f"Links externos verificados: {len(ext)} de {len(externos)} encontrados"))
    itens.append(("aviso" if ext_q else "ok", f"Links externos com erro: {len(ext_q)}"))
    for u, c in ext_q[:30]:
        itens.append(("aviso", f"{c} em {u}"))
    return itens


def check_domain(host):
    itens = []

    def q(tipo, nome):
        try:
            return [x.to_text().strip('"') for x in dns.resolver.resolve(nome, tipo, lifetime=TIMEOUT)]
        except Exception:
            return []

    a = q("A", host)
    itens.append(("info", "Registros A: " + (", ".join(a) or "nenhum")))
    if q("MX", host):
        spf = [t for t in q("TXT", host) if t.lower().startswith("v=spf1")]
        dmarc = [t for t in q("TXT", "_dmarc." + host) if t.upper().startswith("V=DMARC1")]
        itens.append(("ok", "SPF presente") if spf else
                     ("aviso", "SPF ausente: o domínio recebe e-mail e pode ser falsificado"))
        itens.append(("ok", "DMARC presente") if dmarc else
                     ("aviso", "DMARC ausente"))
    else:
        itens.append(("info", "Sem registros MX (o domínio não recebe e-mail)"))
    raiz = host[4:] if host.startswith("www.") else host
    try:
        d = requests.get(f"https://rdap.org/domain/{raiz}", timeout=TIMEOUT,
                         headers={"User-Agent": UA}).json()
        for ev in d.get("events", []):
            if ev.get("eventAction") == "expiration":
                itens.append(("info", f"Registro expira em {ev.get('eventDate', '')[:10]}"))
        for ent in d.get("entities", []):
            if "registrar" in ent.get("roles", []):
                vc = ent.get("vcardArray", [None, []])[1]
                nome = next((v[3] for v in vc if v[0] == "fn"), "desconhecido")
                itens.append(("info", f"Registrador: {nome}"))
    except Exception as e:
        itens.append(("info", f"Dados RDAP indisponíveis: {type(e).__name__}"))
    return itens


def check_cves(versoes, log, cancelado):
    vistos = list(dict.fromkeys(versoes))[:5]
    if not vistos:
        return [("info", "Nenhuma versão de software identificada; sem busca de CVE")]
    itens = []
    for prod, ver in vistos:
        if cancelado():
            raise Cancelado()
        time.sleep(6)  # NVD sem chave: cerca de 5 requisições a cada 30 s
        log(f"Consultando CVEs para {prod} {ver} (NVD)")
        try:
            d = requests.get("https://services.nvd.nist.gov/rest/json/cves/2.0",
                             params={"keywordSearch": f"{prod} {ver}", "resultsPerPage": 5},
                             headers={"User-Agent": UA}, timeout=20).json()
            total = d.get("totalResults", 0)
            ids = [c["cve"]["id"] for c in d.get("vulnerabilities", [])][:3]
            if total:
                itens.append(("aviso", f"{prod} {ver}: {total} resultado(s) por palavra-chave "
                                       f"(ex.: {', '.join(ids)}). Verifique se se aplicam."))
            else:
                itens.append(("info", f"{prod} {ver}: nenhum resultado por palavra-chave"))
        except Exception as e:
            itens.append(("info", f"{prod} {ver}: consulta NVD indisponível ({type(e).__name__})"))
    itens.append(("info", "A busca é por palavra-chave: pode gerar falsos positivos e falsos negativos."))
    return itens


def analisar(url, log, avanco, cancelado):
    """Roda todas as etapas. avanco(fração 0..1, texto) atualiza a interface."""
    p = urllib.parse.urlsplit(url if "://" in url else "https://" + url)
    host = p.hostname
    if not host:
        raise ValueError("URL inválida")
    inicio = agora()
    sess = requests.Session()
    sess.headers["User-Agent"] = UA
    secoes, versoes = [], []

    def etapa(i, frac=0.0):
        if cancelado():
            raise Cancelado()
        avanco((i + frac) / len(ETAPAS), ETAPAS[i])
        log(f"== {ETAPAS[i]}")

    etapa(0)
    secoes.append((ETAPAS[0], seguro(check_tls, host)))
    etapa(1)
    secoes.append((ETAPAS[1], seguro(check_redirect, sess, host)))
    etapa(2)
    try:
        r = sess.get(f"https://{host}/", timeout=TIMEOUT)
        secoes.append(("Cabeçalhos de segurança e cookies", seguro(check_headers, r)))
        secoes.append(("Tecnologias detectadas", seguro(check_tech, r, versoes)))
    except requests.RequestException as e:
        secoes.append((ETAPAS[2], [("erro", f"Falha ao acessar a página principal: {type(e).__name__}")]))
    etapa(3)
    secoes.append((ETAPAS[3], seguro(check_links, sess, host, log, cancelado,
                                     lambda f: avanco((3 + f) / len(ETAPAS), ETAPAS[3]))))
    etapa(4)
    secoes.append((ETAPAS[4], seguro(check_domain, host)))
    etapa(5)
    secoes.append((ETAPAS[5], seguro(check_cves, versoes, log, cancelado)))
    avanco(1.0, "Concluído")

    penal = sum(min(40, sum(5 if n == "aviso" else 15 if n == "erro" else 0 for n, _ in its))
                for _, its in secoes)
    return {"url": f"https://{host}", "host": host, "inicio": inicio, "fim": agora(),
            "secoes": secoes, "nota": max(0, 100 - penal)}
