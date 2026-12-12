# ScanSeguro

Ferramenta de desktop para Windows que analisa sites próprios ou com autorização explícita.
Só faz requisições de leitura (GET/HEAD) e consultas DNS, RDAP e NVD. Não testa vulnerabilidades nem envia payloads.

## Opção A: executável (duplo clique)
1. Rode `build.bat` uma vez (requer Python 3.11+ instalado).
2. Abra `dist\ScanSeguro.exe`.
3. O Windows SmartScreen pode alertar, pois o executável não é assinado: "Mais informações" > "Executar assim mesmo".

## Opção B: script
1. Instale Python 3.11+ marcando "Add Python to PATH".
2. Dê duplo clique em `executar.bat`.

## Uso
1. Digite a URL do site.
2. Confirme a autorização na caixa que aparece. Sem confirmação, nada é analisado.
3. Acompanhe o progresso e salve o relatório (HTML e TXT).

## Limites
- Até 100 páginas internas, 1 requisição por segundo, robots.txt respeitado.
- CVEs são buscas por palavra-chave: exigem verificação manual.
- A nota é indicativa, não uma medida de segurança.
