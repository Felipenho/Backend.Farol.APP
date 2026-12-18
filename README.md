# Farol | Backend

A API FastAPI valida sessões e permissões, consulta e grava dados operacionais no SQL Server e registra as solicitações que o Worker processa. Não há chamadas HTTP do backend para o Worker.

## Azure Container Apps

- Use **ingresso interno**, porta de destino **8000**, no mesmo ambiente da interface. A sonda HTTP é `GET /api/health`. Informe ao frontend o [FQDN interno do serviço](https://learn.microsoft.com/en-us/azure/container-apps/connect-apps).
- Injete as variáveis de [.env.example](.env.example) na revisão. Defina explicitamente `GOVWEB_AUTH_MODE=oidc`. Sem o modo de autenticação, a API recusa a inicialização. `GOVWEB_PUBLIC_ORIGIN` é a origem HTTPS pública do frontend, sem barra final. O valor de `GOVWEB_BFF_KEY` é o mesmo de `FAROL_BFF_KEY` na interface. Use um segredo aleatório em base64url com pelo menos 43 caracteres.
- `GOVWEB_DB_SERVER` recebe o FQDN e a porta, por exemplo `sql.interno.exemplo,1433`. O DBA prepara o banco `DataGovernance` e o login da API com o pacote de **Farol.Database**. São necessários DNS, rota privada e certificado confiável. Mantenha `GOVWEB_TRUST_SERVER_CERT=false`.
- `GOVWEB_CRED_KEY` e `GOV_CRED_KEY` do Worker devem ser iguais. `GOVWEB_LOCAL_AUTH_KEY` e `GOVWEB_SSO_KEY` são exclusivas da API. Use três chaves Fernet distintas, preserve-as em atualizações e mantenha os segredos fora do Git.
- A entrada `python -m govweb.servidor` verifica a release antes de iniciar. Nenhum DDL é executado. O primeiro acesso requer a emissão de código em terminal privado por operador autorizado com a identidade SQL de instalação. A rotina é `python -m govweb.local_instalacao emitir-codigo --operador "Nome do operador" --motivo "Primeira instalação"`. O login SQL do serviço não deve receber essa permissão.

## Uso local e validação

Copie o exemplo para `.env` e preencha-o. Crie uma vez `docker network create --internal farol-api` para a interface e a API. O Compose local usa a rede externa de mesmo nome, sem publicar a porta do backend no host. O banco deve estar acessível pelo endereço configurado.

```bash
docker compose up -d --build --wait
docker build --target runtime --build-arg "FAROL_REVISION=$(git rev-parse HEAD)" -t farol-backend:local .
docker build --target test -t farol-backend:test .
docker run --rm --network none -e GOVWEB_AUTH_MODE=dev -v "$PWD/tests_unit:/app/tests_unit:ro" --entrypoint python farol-backend:test -m pytest -q -p no:cacheprovider /app/tests_unit
```

### Com SQL Server em Docker

Para usar o banco descartável, inicie primeiro o laboratório de **Farol.Database**. Em um `.env` exclusivo de desenvolvimento, use `GOVWEB_DB_SERVER=sqlserver,1433` e defina `GOVWEB_SQL_PASSWORD` com a senha de teste de `GOVWEB_PASSWORD`. Apenas para o certificado autoassinado desse laboratório, use `GOVWEB_TRUST_SERVER_CERT=true`. Preserve as demais chaves de teste combinadas entre os serviços.

```bash
docker compose -f compose.yaml -f compose.lab.yaml up -d --build --wait
```

O arquivo adicional conecta o serviço à rede interna do banco. Se o nome do projeto do laboratório mudar, ajuste `FAROL_LAB_NETWORK`. Use os mesmos dois arquivos com `down` antes de encerrar o laboratório.

### Testes de integração

Execute os testes em `tests/` separadamente de `tests_unit/`. Eles usam as fixtures de SQL Server do laboratório. Reserve a base descartável `DataGovernance_TesteWeb`, monte os scripts publicados por **Farol.Database** em `/sql:ro` ou defina `GOV_SQL_DIR` e monte `tests/` em `/tests:ro`. As variáveis de teste são `GOVWEB_AUTH_MODE=dev`, `GOVWEB_DB_SERVER`, `GOVWEB_DB_DATABASE`, `GOV_SQL_USER`, `GOV_SQL_PASSWORD` e `GOVWEB_CRED_KEY`. Não aponte a suíte para uma instância de produção.

## Compatibilidade

Execute `python3 ops/test-compatibilidade.py` para testar as regras sem Docker. Mantenha a versão do pacote alinhada em `pyproject.toml`, `uv.lock` e `ARG FAROL_VERSION`. A checagem abaixo inspeciona imagens locais sem executá-las. Informe as três referências e seus respectivos commits completos. O backend precisa atender à API exigida pela interface e concordar com o Worker sobre fila, autorização e release do banco.

```bash
python3 ops/compatibilidade.py --frontend "$imagem_web" "$sha_web" \
  --backend "$imagem_api" "$sha_api" --worker "$imagem_worker" "$sha_worker"
```

Base da separação em `DataGovernance`, revisão `00adf7a9e724f2d1408a010775db184814d0993b`.
