# TLS and HTTP Audit Lab

Script defensivo para validar, em um alvo autorizado, negociação TLS, versão
HTTP, certificado apresentado e cabeçalhos básicos. O alvo padrão é local e o
número de requisições é limitado.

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

