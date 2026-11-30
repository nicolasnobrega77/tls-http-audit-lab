# TLS and HTTP Audit Lab

Laboratório defensivo para auditar TLS e HTTP em alvos autorizados com `curl`,
OpenSSL/libcurl e Nmap. A cobertura inclui negociação TLS/HTTP, certificado,
ALPN, cifras, parâmetros DH, compressão, headers e verificações NSE opt-in.

Os alvos padrão são locais. Qualquer hostname externo precisa ser incluído
explicitamente na allowlist da execução.

## Auditoria curl

```bash
TARGET_URL=https://localhost:8443/health ./scripts/audit-tls.sh
```

Para mTLS local, informe caminhos fora do repositório:

```bash
CLIENT_CERT=/secure/client.pem CLIENT_KEY=/secure/client.key \
TARGET_URL=https://localhost:8443/health ./scripts/audit-tls.sh
```

O script não executa exploração, fuzzing ou alteração do servidor. Certificados,
chaves e resultados são ignorados pelo Git.

## Auditoria Nmap

Inspecionar o comando de uma coleta local sem executá-lo:

```bash
./scripts/audit-nmap.sh --host 127.0.0.1 --ports 443,8443 \
  --profile ciphers --dry-run
```

Executar contra um ambiente explicitamente autorizado:

```bash
ALLOWED_HOSTS=qa.example.test \
./scripts/audit-nmap.sh --host qa.example.test --ports 443 --profile ciphers
```

Perfis disponíveis:

- `baseline`: `ssl-cert` e `tls-alpn`;
- `ciphers`: adiciona `ssl-enum-ciphers` e `ssl-dh-params`;
- `http`: adiciona título, headers de segurança e métodos HTTP anunciados;
- `active-nse`: Heartbleed, CCS Injection, POODLE e DROWN, somente com opt-in;
- `all`: reúne todos os perfis, também com opt-in.

O guia [Perfis Nmap e interpretação](docs/nmap-profiles.md) documenta os
comandos, os oráculos, as limitações e os artefatos gerados. Cada execução
produz saída normal, grepable, XML, metadados e um resumo Markdown.

## Guardrails

- um único host por execução;
- portas explícitas, timeout, retentativas limitadas e temporização `-T3`;
- nenhuma descoberta de rede, `-p-`, evasão ou tentativa de credenciais;
- NSEs de vulnerabilidade exigem `CONFIRM_ACTIVE_NSE=YES`;
- CI valida os scripts sem realizar qualquer varredura de rede.

Use somente em sistemas próprios ou com autorização formal e janela aprovada.
