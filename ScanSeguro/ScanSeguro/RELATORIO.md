# ScanSeguro: relatório técnico do projeto

Este documento descreve em detalhes o que o ScanSeguro faz, como está organizado, como é executado, quais são seus limites e o que ainda não foi feito. Ele serve como referência para quem for usar, revisar ou evoluir o código.

---

## 1. Visão geral

ScanSeguro é uma ferramenta de desktop para Windows que faz uma análise **passiva e não destrutiva** de um site. Ela gera um relatório com achados classificados (OK, AVISO, ERRO, INFO) e uma nota indicativa de 0 a 100.

**Objetivo:** consolidar em um único relatório verificações básicas de segurança e configuração que normalmente exigiriam várias ferramentas.

**Público-alvo:** o próprio dono de um site, ou alguém com autorização explícita e por escrito para analisá-lo.

**Não é:** um scanner de vulnerabilidades, um pentest, nem substituto de ferramentas consolidadas como Mozilla Observatory, SSL Labs, securityheaders.com ou OWASP ZAP.

---

## 2. Princípios de segurança e uso responsável

- **Autorização obrigatória antes de qualquer requisição.** O programa mostra o domínio que será analisado e pergunta se o operador tem autorização explícita. Sem confirmação "Sim", nenhuma requisição é feita.
- **Somente leitura.** Usa apenas GET e HEAD. Não envia payloads, não faz fuzzing, não testa injeção, não usa wordlists de diretórios e não tenta acessar áreas administrativas ou caminhos sensíveis (como `/.env`, `/.git` ou `/admin`).
- **Identificação transparente.** O User-Agent é `ScanSeguro/1.0 (analise autorizada pelo responsavel)`.
- **Respeito a limites.** Robots.txt é consultado antes de rastrear, há 1 segundo entre requisições e o rastreamento para em 100 páginas internas.
- **Registro da autorização.** Data e hora da confirmação aparecem no relatório.

**Limite conhecido:** a confirmação é uma caixa de diálogo. O programa não verifica se o operador é o dono do site. A verificação de posse do domínio (registro TXT no DNS ou arquivo na raiz) **não foi implementada**.

---

## 3. Funcionalidades

### 3.1 Confirmação de autorização (`main.py`)
1. O operador digita a URL. Se não tiver esquema, `https://` é assumido.
2. O programa normaliza para `https://<host>`, descartando caminho e parâmetros.
3. Uma caixa de diálogo mostra o site que será analisado e pergunta sobre a autorização.
4. Se a resposta for "Não", a análise é cancelada e registrada no log.
5. Se for "Sim", a data e hora são guardadas e a análise começa.

### 3.2 Certificado HTTPS/TLS (`check_tls`)
- Conecta na porta 443 com verificação de certificado ativa (`ssl.create_default_context`).
- Reporta o emissor (organizationName).
- Calcula dias até a expiração:
  - expirado: ERRO
  - menos de 15 dias: ERRO
  - menos de 30 dias: AVISO
  - 30 dias ou mais: OK
- Reporta a versão negociada do protocolo. TLS 1.2 e 1.3 são OK; qualquer outra versão negociada gera AVISO.
- Certificado inválido (falha de verificação) gera ERRO com a mensagem da biblioteca SSL.

**Limite:** não testa se o servidor aceita TLS 1.0 ou 1.1. A biblioteca padrão do Python já recusa essas versões por padrão, então o programa só informa a versão negociada.

### 3.3 Redirecionamento HTTP para HTTPS (`check_redirect`)
- Faz GET em `http://<host>/` sem seguir redirecionamentos.
- OK se a resposta for 301, 302, 307 ou 308 com `Location` começando por `https://`.
- AVISO caso contrário.
- Se a porta 80 estiver inacessível, gera INFO.

### 3.4 Cabeçalhos de segurança (`check_headers`)
Verifica a presença de:
- Strict-Transport-Security (HSTS)
- Content-Security-Policy
- X-Frame-Options
- X-Content-Type-Options
- Referrer-Policy
- Permissions-Policy

Ausência gera AVISO. Presença gera OK.

**Cookies:** lê os cabeçalhos `Set-Cookie` da página inicial e verifica as flags `Secure`, `HttpOnly` e `SameSite`. Cookie sem alguma delas gera AVISO. Sem cookies, gera INFO.

**Limite:** só verifica a página inicial, não as demais páginas.

### 3.5 Tecnologias detectadas (`check_tech`)
Detecção passiva a partir de:
- Cabeçalho `Server`. Se contiver versão (formato `Produto/versão`), gera AVISO, porque expõe a versão.
- Cabeçalho `X-Powered-By`. Sempre gera AVISO, porque expõe a tecnologia.
- Meta tag `generator`.
- Indício de WordPress pela string `wp-content` no HTML.

As versões encontradas alimentam a verificação de CVEs (seção 3.8).

**Limite:** não identifica frameworks JavaScript, CMS além do WordPress, nem bibliotecas por assinatura de arquivo.

### 3.6 Links quebrados (`check_links`)
**Links internos:**
- Começa em `https://<host>/` e segue os links `<a href>` que apontam para o mesmo host.
- Lê `robots.txt` e respeita as regras para o User-Agent do ScanSeguro.
- Limite de **100 páginas** (`MAX_PAGES`). Cada página verificada conta, inclusive as que o robots.txt bloqueou.
- Intervalo de **1 segundo** entre requisições (`DELAY`).
- Status 400 ou superior, ou erro de conexão, conta como quebrado.
- Só o HTML é lido em busca de novos links. Imagens, PDFs e outros arquivos são verificados apenas pelo status quando aparecem como link.
- Se houver mais páginas do que o limite, o relatório informa.

**Links externos:**
- Até **30** links externos, em ordem alfabética.
- Verificação com HEAD, com 1 segundo entre requisições.
- Conta como quebrado apenas status 404, 410 ou 500 e acima.
- Erros de conexão são ignorados de propósito, para evitar falso positivo causado pela rede do operador.
- Status 405 (HEAD não permitido) não é contado como erro.

### 3.7 Domínio (`check_domain`)
**DNS:**
- Registros A do host.
- Registros MX. Se houver MX, verifica:
  - SPF (registro TXT começando com `v=spf1`) no domínio. Ausente gera AVISO.
  - DMARC (registro TXT em `_dmarc.<host>` começando com `v=DMARC1`). Ausente gera AVISO.
- Sem MX, gera INFO.

**Registro público (RDAP):**
- Consulta `https://rdap.org/domain/<domínio>`.
- Remove o prefixo `www.` antes de consultar. Subdomínios que não são o domínio registrado podem não ser encontrados.
- Reporta a data de expiração do registro e o nome do registrador.
- Se a consulta falhar, gera INFO.

### 3.8 Vulnerabilidades conhecidas (`check_cves`)
- Usa as versões de software detectadas nas seções 3.5 e 3.5 (cabeçalho Server e meta generator).
- Consulta a API do NVD (`services.nvd.nist.gov`) por palavra-chave, no formato `produto versão`.
- Analisa no máximo **5** pares produto/versão.
- Respeita o limite do NVD sem chave de API: 6 segundos entre consultas.
- Se houver resultados, gera AVISO com o total e até 3 IDs de CVE, pedindo verificação manual.
- Se não houver, gera INFO (não OK, porque não significa que o software está seguro).
- Sempre inclui a ressalva de que a busca por palavra-chave pode gerar falsos positivos e falsos negativos.

**Limites importantes:**
- Busca por palavra-chave não confirma que a versão exposta é vulnerável. Distribuições Linux, por exemplo, aplicam correções sem mudar o número de versão.
- Se nenhuma versão for detectada, a etapa é pulada.

### 3.9 Nota indicativa
- Começa em 100.
- Cada AVISO subtrai 5 pontos. Cada ERRO subtrai 15.
- Cada seção tem desconto máximo de 40 pontos, para uma seção não dominar a nota.
- Mínimo 0.

**Atenção:** a nota é uma contagem de achados, não uma medida de segurança. Um site pode ter nota alta e ainda ser inseguro, e vice-versa.

---

## 4. Interface

- Janela Tkinter com título "ScanSeguro - análise de sites", tamanho inicial 780x580 e mínimo 640x480.
- Campo de URL. A tecla Enter também inicia a análise.
- Botão **Analisar**, desabilitado durante a análise.
- Barra de progresso e linha de status com a etapa atual.
- Log com timestamps. Ao final, lista erros e avisos.
- Botão **Cancelar análise**. O cancelamento acontece entre requisições, então pode levar alguns segundos.
- Botão **Salvar relatório...**. Ao concluir, a caixa de salvar abre automaticamente.
- A análise roda em uma thread separada. A interface se comunica com ela por uma fila, então não congela.

---

## 5. Relatórios

Ao salvar, são gerados dois arquivos com o mesmo nome base:

- **HTML** (`<nome>.html`): página autocontida, com CSS embutido, cabeçalho com dados da análise e cada seção com seus achados coloridos por nível.
- **TXT** (`<nome>.txt`): versão em texto puro, para arquivo e para colar em outros sistemas.

Ambos contêm: site analisado, início e fim da análise, data e hora da autorização, nota indicativa, cada seção com seus achados e a ressalva final.

Todo conteúdo vindo do site analisado é escapado no HTML (`html.escape`), para que um nome de cookie ou um cabeçalho malicioso não injete código no relatório.

---

## 6. Arquitetura e estrutura de arquivos

```
ScanSeguro/
├── main.py           Interface Tkinter, fluxo de autorização, fila de mensagens da thread
├── scanner.py        Todas as verificações e a função analisar()
├── report.py         Geração dos relatórios HTML e TXT
├── requirements.txt  Dependências (requests, dnspython)
├── executar.bat      Instala dependências e roda main.py (Opção B)
├── build.bat         Gera dist\ScanSeguro.exe com PyInstaller (Opção A)
├── README.md         Instruções de instalação e uso
├── RELATORIO.md      Este documento
└── .gitignore        Ignora arquivos gerados pelo build e cache do Python
```

### 6.1 Fluxo de execução
1. `main.py` abre a janela.
2. Ao clicar em Analisar, valida a URL e pede autorização.
3. Com autorização, inicia uma thread que chama `scanner.analisar()`.
4. `analisar()` executa as seis etapas em sequência e envia progresso e log pela fila.
5. Ao terminar, `main.py` calcula a exibição, pergunta onde salvar e chama `report.salvar()`.

### 6.2 Funções principais (`scanner.py`)
| Função | Responsabilidade |
|---|---|
| `analisar(url, log, avanco, cancelado)` | Orquestra as etapas e calcula a nota |
| `seguro(fn, *args)` | Envolve cada etapa. Falha em uma etapa vira ERRO e não derruba as outras |
| `check_tls(host)` | Certificado e protocolo TLS |
| `check_redirect(sess, host)` | Redirecionamento HTTP para HTTPS |
| `check_headers(r)` | Cabeçalhos de segurança e cookies |
| `check_tech(r, versoes)` | Tecnologias detectadas e versões para CVE |
| `check_links(...)` | Rastreamento interno e verificação de links externos |
| `check_domain(host)` | DNS, SPF, DMARC e RDAP |
| `check_cves(versoes, log, cancelado)` | Consulta ao NVD por palavra-chave |

### 6.3 Classes e constantes
- `Cancelado`: exceção usada para interromper a análise quando o usuário cancela.
- `_Links`: parser HTML que extrai `href` de tags `<a>`.
- `UA`, `MAX_PAGES` (100), `DELAY` (1.0 s), `TIMEOUT` (10 s), `MAX_EXTERNOS` (30), `SEC_HEADERS`, `ETAPAS`: todos em `scanner.py`, no topo do arquivo. Para mudar limites, edite essas constantes.

---

## 7. Dependências

| Pacote | Versão mínima | Uso |
|---|---|---|
| Python | 3.11+ | Runtime (testado apenas por sintaxe, veja seção 10) |
| requests | 2.31 | Requisições HTTP, sessões e cookies |
| dnspython | 2.4 | Consultas DNS (A, MX, TXT) |
| tkinter | incluído no Python | Interface gráfica |
| PyInstaller | qualquer (instalado pelo build.bat) | Gerar o `.exe` |

Bibliotecas padrão usadas: `ssl`, `socket`, `urllib`, `html`, `queue`, `threading`, `re`, `time`, `datetime`, `os`.

Fontes externas consultadas em tempo de execução: `rdap.org`, `services.nvd.nist.gov` e os próprios sites analisados.

---

## 8. Como executar

**Script (sem gerar executável):**
1. Instale Python 3.11+ marcando "Add Python to PATH".
2. Dê duplo clique em `executar.bat`.

**Executável:**
1. Com Python instalado, dê duplo clique em `build.bat`.
2. Abra `dist\ScanSeguro.exe`.
3. Se o SmartScreen alertar, clique em "Mais informações" e depois "Executar assim mesmo". O executável não é assinado digitalmente.

**Arquivos gerados pelo build** (`build/`, `dist/` e `ScanSeguro.spec`) não devem ser enviados ao GitHub. O `.gitignore` já os exclui.

---

## 9. Saídas e exemplo de estrutura do relatório

```
RELATÓRIO DE ANÁLISE - ScanSeguro
============================================================
Site: https://exemplo.com.br
Início: dd/mm/aaaa hh:mm:ss   Fim: dd/mm/aaaa hh:mm:ss
Autorização confirmada pelo operador em: dd/mm/aaaa hh:mm:ss
Nota indicativa: 75/100

CERTIFICADO HTTPS/TLS
---------------------
[INFO] Emissor: ...
[OK] Certificado válido por mais 120 dias
...
```

(Valores de exemplo. A estrutura é a mesma no HTML, com cores por nível.)

---

## 10. Estado de testes (leia antes de confiar)

| Item | Situação |
|---|---|
| Sintaxe Python (`py_compile`) | Verificada em todos os módulos |
| Geração de relatórios TXT e HTML | Testada com dados fictícios, incluindo escape de HTML |
| Execução das verificações contra sites reais | **Não testada neste ambiente** |
| Interface Tkinter | **Não executada** (ambiente sem display Windows) |
| Geração do `.exe` com PyInstaller | **Não executada** |
| Execução no Windows | **Não testada** |

Antes de usar em produção, execute `executar.bat` contra um site seu e verifique: a janela abre, a caixa de autorização aparece, o progresso avança, o cancelamento funciona e os dois relatórios são salvos.

---

## 11. Limitações conhecidas

1. **Autorização não verificada.** Qualquer pessoa que rode o programa pode confirmar a caixa e analisar qualquer site. A responsabilidade pelo uso é do operador.
2. **Posse do domínio não implementada.** Não há verificação por registro DNS ou arquivo na raiz.
3. **Protocolos TLS antigos não são testados** (seção 3.2).
4. **CVEs por palavra-chave** geram falsos positivos e negativos (seção 3.8). Distribuições que aplicam correções sem mudar a versão não são distinguidas.
5. **Cobertura parcial de tecnologias.** Só WordPress é identificado por assinatura específica.
6. **Limite de páginas inclui URLs bloqueadas pelo robots.txt**, então um site com muitas regras de bloqueio pode ter menos páginas verificadas do que o número sugere.
7. **Apenas a página inicial** é analisada para cabeçalhos, cookies e tecnologias.
8. **Links externos:** só 30 são verificados, e apenas com HEAD.
9. **Subdomínios** não são tratados como domínios registrados separados no RDAP.
10. **Nota indicativa** não mede segurança real.
11. **Abertura automática do HTML** não foi implementada.
12. **Sem tratamento de sites atrás de proteção anti-bot** (Cloudflare e similares podem devolver 403 ou desafios, o que gera falsos ERROS de link).
13. **Sem suporte a idiomas além do português** na interface e nos relatórios.
14. **Executável não assinado**, o que gera alertas do SmartScreen e possíveis falsos positivos de antivírus.

---

## 12. Possíveis evoluções

- Verificação de posse do domínio por registro TXT ou arquivo na raiz.
- Teste de TLS 1.0/1.1 por conexão explícita com versão forçada.
- Cache local de consultas ao NVD, para não repetir a espera de 6 segundos.
- Exportação em JSON, útil para integração com outras ferramentas.
- Testes automatizados (`pytest`) com servidores locais de teste, sem depender de sites externos.
- Opção de abrir o HTML automaticamente ao final.
- Assinatura digital do executável.

---

## 13. Ressalva legal e ética

O uso desta ferramenta em sites de terceiros sem autorização pode configurar acesso não autorizado, dependendo da legislação do local. No Brasil, a Lei 12.737/2012 e o Marco Civil da Internet tratam de situações semelhantes. A responsabilidade pelo uso é de quem executa o programa. Este projeto não deve ser usado para atacar, invadir ou obter dados de terceiros.

---

## 14. Licença

Não definida. Antes de publicar no GitHub, escolha uma licença (por exemplo, MIT) e adicione um arquivo `LICENSE`. Sem licença, o código fica protegido por direitos autorais padrão e outras pessoas não podem usá-lo legalmente.
