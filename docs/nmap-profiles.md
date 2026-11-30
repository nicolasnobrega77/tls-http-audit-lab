# Perfis Nmap e interpretação

Este laboratório trabalha com **um host por execução**, portas explicitamente
informadas, temporização moderada (`-T3`), duas retentativas e timeout por host.
Ele não faz descoberta de sub-rede, varredura de todas as portas, evasão,
exploração ou tentativa de credenciais.

## Perfis disponíveis

| Perfil | Scripts NSE | Objetivo | Observação |
|---|---|---|---|
| `baseline` / `certificate` | `ssl-cert`, `tls-alpn` | Certificado, SAN, vigência, chave pública e protocolos HTTP anunciados | Perfil padrão |
| `ciphers` | anteriores + `ssl-enum-ciphers`, `ssl-dh-params` | Protocolos, cifras, força mínima, compressão e parâmetros DH | Gera múltiplos handshakes |
| `http` | baseline + `http-title`, `http-headers`, `http-security-headers`, `http-methods` | Metadados HTTP, headers defensivos e métodos anunciados | Pode enviar `OPTIONS` |
| `active-nse` | baseline + scripts CVE | Evidência direcionada de vulnerabilidades TLS históricas | Exige opt-in explícito |
| `all` | todos os anteriores | Coleta completa em uma janela autorizada | Exige opt-in explícito |

Os scripts CVE opt-in são:

- `ssl-heartbleed` — Heartbleed (CVE-2014-0160);
- `ssl-ccs-injection` — CCS Injection (CVE-2014-0224);
- `ssl-poodle` — POODLE (CVE-2014-3566);
- `sslv2-drown` — DROWN (CVE-2016-0800).

## Exemplos seguros

Pré-visualizar uma auditoria local:

```bash
./scripts/audit-nmap.sh --host 127.0.0.1 --ports 443,8443 \
  --profile ciphers --dry-run
```

Executar contra um hostname que pertence ao escopo autorizado:

```bash
ALLOWED_HOSTS=qa.example.test \
./scripts/audit-nmap.sh --host qa.example.test --ports 443 --profile ciphers
```

Executar os NSEs ativos somente após autorização nominal e confirmação da
janela:

```bash
ALLOWED_HOSTS=qa.example.test CONFIRM_ACTIVE_NSE=YES \
./scripts/audit-nmap.sh --host qa.example.test --ports 443 --profile active-nse
```

## Leitura dos resultados

- `ssl-cert`: confirme cadeia em ferramenta própria, vigência, SAN do host e
  política de tamanho/algoritmo da chave. O Nmap coleta metadados, mas não
  substitui a validação completa do cliente TLS.
- `ssl-enum-ciphers`: a nota A é calculada pelo script para a cifra/troca de
  chaves. Ela **não equivale** a uma nota global do SSL Labs.
- `compressors: NULL`: nessa seção significa compressão TLS desabilitada; não é
  a mesma coisa que aceitar uma ciphersuite `WITH_NULL`.
- Procure e trate conforme a política: TLS 1.0/1.1, RC4, 3DES/DES-CBC3,
  `TLS_*_WITH_NULL_*`, RSA estática (`TLS_RSA_WITH_*`) e DH inferior ao mínimo
  aprovado.
- ECDHE com AES-GCM ou ChaCha20-Poly1305 é um indicador favorável, mas precisa
  ser reconciliado com a política criptográfica da organização.
- `open`, `closed` e `filtered` descrevem a observação do ponto de origem do
  teste. CDN, WAF e firewall podem fazer o resultado representar a borda, não a
  origem.
- Ausência de `VULNERABLE` não aprova automaticamente um caso. Timeout, script
  ausente, mTLS, bloqueio da borda ou saída vazia são resultados inconclusivos.

## Evidências geradas

Cada execução usa `-oA` e produz:

- `.nmap`: leitura humana;
- `.gnmap`: formato simplificado do Nmap;
- `.xml`: fonte estruturada para automação;
- `-metadata.txt`: escopo, horário, perfil e versão da ferramenta;
- `-summary.md`: resumo criado a partir do XML.

Os artefatos ficam em `output/` e não são versionados.

