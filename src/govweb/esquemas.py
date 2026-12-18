"""Contratos compartilhados da API: erro padrao, respostas e metadados do OpenAPI.

Ate 2026-08-12 o Swagger do govweb era um LISTADOR DE ROTAS, nao uma referencia:
zero `tags`, zero `summary`, zero `responses`, zero `response_model` em 72 rotas.
Consequencia pratica: todas as operacoes caiam numa unica secao `default`, e os
codigos que a API DE FATO devolve - 401 (6x), 403 (3x), 404 (15x), 409 (14x) e
422 (33x) - eram INVISIVEIS. Os 422 sao o caso grave: nao sao erro de schema, sao
REGRAS DE NEGOCIO (fonte exige teste de conexao recente, servidor tem que ser
FQDN+porta, parametro tem faixa propria). Quem integrasse descobriria na tentativa.

Este modulo centraliza o que era para estar declarado, para nao repetir 72 vezes.
"""
from __future__ import annotations

from pydantic import BaseModel, Field


class ErroValidacao(BaseModel):
    """Falha de um campo da requisicao, sem ecoar o valor recebido."""

    campo: str = Field(description="Caminho do campo na requisicao.", examples=["body.nome"])
    mensagem: str = Field(description="Motivo legivel da rejeicao.", examples=["Field required"])
    codigo: str = Field(description="Codigo estavel emitido pelo validador.", examples=["missing"])


class ErroDetalhe(BaseModel):
    """Envelope uniforme dos erros HTTP devolvidos pela API."""

    detail: str = Field(description="Mensagem legivel do que impediu a operacao.",
                        examples=["Ambiente inexistente: PRD (cadastre em Ambientes primeiro)"])
    correlacao_id: str = Field(
        description="Mesmo identificador devolvido no header X-Request-ID.",
        examples=["f2be51a391dd4bd0"],
    )
    codigo: str | None = Field(
        default=None,
        description="Codigo estavel da regra de negocio, quando o cliente precisa distinguir falhas.",
        examples=["FONTE_VERSAO_DIVERGENTE"],
    )
    impacto_atual: int | None = Field(
        default=None,
        ge=0,
        description=(
            "Quantidade corrente de recursos afetados. Presente apenas quando uma "
            "confirmacao de impacto ficou obsoleta."
        ),
        examples=[3],
    )
    erros: list[ErroValidacao] | None = Field(
        default=None,
        description="Falhas por campo. Presente apenas na validacao estrutural da requisicao.",
    )


def _r(descricao: str) -> dict:
    return {
        "model": ErroDetalhe,
        "description": descricao,
        "headers": {
            "X-Request-ID": {
                "description": "Identificador de correlacao da requisicao.",
                "schema": {"type": "string"},
            }
        },
    }


# Aplicado no APIRouter inteiro: descreve o que QUALQUER rota pode devolver.
RESPOSTAS_COMUNS: dict[int | str, dict] = {
    401: _r("Sessao ausente, expirada ou revogada; autentique-se novamente. "
            "O acesso corporativo e local usa a sessao opaca encaminhada pelo BFF."),
    403: _r("Autenticado, mas o papel nao tem a capacidade exigida por esta rota. "
            "Papeis: VIEWER le; OPERADOR opera coleta; CURADOR cura PII; ADMIN administra."),
    422: _r("Requisicao invalida. `detail` e sempre texto; validacao estrutural tambem traz "
            "`erros` (campo, mensagem e codigo), sem ecoar os valores recebidos. Regras de "
            "negocio usam apenas `detail` - ex.: teste de conexao vencido ou valor fora da faixa."),
    500: _r("Erro interno. A resposta nao expoe excecao nem detalhes da infraestrutura; use "
            "`correlacao_id`/`X-Request-ID` para localizar o evento nos logs."),
}

# Para rotas que operam sobre um recurso identificado.
RESPOSTAS_RECURSO: dict[int | str, dict] = {
    **RESPOSTAS_COMUNS,
    404: _r("Recurso nao encontrado (ou ja removido)."),
}

# Para rotas de escrita com unicidade / integridade.
RESPOSTAS_ESCRITA: dict[int | str, dict] = {
    **RESPOSTAS_RECURSO,
    409: _r("Conflito: o recurso mudou desde a leitura, ja existe registro com essa chave "
            "natural, ou a remocao violaria integridade (ex.: colecao nao vazia)."),
}

RESPOSTA_SERVICO_INDISPONIVEL = _r(
    "O componente assincrono necessario para concluir a operacao nao apresentou "
    "batimento recente. Tente novamente depois do intervalo indicado."
)
RESPOSTA_SERVICO_INDISPONIVEL["headers"]["Retry-After"] = {
    "description": "Segundos sugeridos antes de uma nova tentativa.",
    "schema": {"type": "integer", "minimum": 1},
}

# CSV: os dois endpoints de exportacao declaravam application/json - o spec MENTIA
# sobre o content-type (auditoria 2026-08-12).
RESPOSTA_CSV: dict[int | str, dict] = {
    200: {"description": "Arquivo CSV (UTF-8 com BOM), com Content-Disposition de download.",
          "content": {"text/csv": {"schema": {"type": "string", "format": "binary"}}}},
    **RESPOSTAS_COMUNS,
}


TAGS_OPENAPI = [
    {"name": "Saude", "description": "Liveness do servico. Rota publica."},
    {"name": "Inicio", "description": "Numeros consolidados e tendencias do painel inicial."},
    {"name": "Coleta", "description": "Fontes, colecoes, ambientes, janelas, agendas e execucoes - "
                                      "a leitura de tudo que descreve DE ONDE e QUANDO se coleta."},
    {"name": "Catalogo", "description": "O inventario: arvore, busca com ranking, ficha do ativo, "
                                        "linhagem e analise de impacto."},
    {"name": "LGPD", "description": "Colunas sensiveis, fila de curadoria de PII, marcacao "
                                    "(categoria + base legal) e cobertura de classificacao."},
    {"name": "Seguranca", "description": "Quem acessa o que: matriz de permissoes, alto privilegio, "
                                         "permissoes de instancia e higiene de principals."},
    {"name": "Operacao", "description": "Saude da coleta, crescimento e alertas persistidos."},
    {"name": "Gestao", "description": "ESCRITA operacional: cadastro de fontes/credenciais/ambientes/"
                                      "janelas/agendas, coleta sob demanda, parametros, padroes de PII "
                                      "e bases legais. Exige OPERADOR; as rotas sensiveis, ADMIN."},
    {"name": "Administracao", "description": "Usuarios espelhados do Entra e trilha de auditoria. "
                                             "Exige ADMIN."},
]


DESCRICAO_API = """
API do **Farol**, a plataforma de governanca de dados e LGPD sobre o metastore
`DataGovernance`.

O Farol inventaria **metadado** - a ficha de cada dado (nome, tipo, permissao,
classificacao), nunca o conteudo das tabelas.

## Autenticacao

O backend **nunca e exposto diretamente**: o frontend Next.js faz proxy de `/api/*`,
descarta credencial vinda do cliente (anti-spoofing) e injeta a da sessao.

| Modo | Como a identidade chega |
|---|---|
| `entra` (producao) | `Authorization: Bearer <id_token>`, validado via JWKS (RS256) |
| `dev` (laboratorio) | headers `X-Dev-Email` e `X-Dev-Papel` |

## Papeis (RBAC por capability)

**OPERADOR e CURADOR sao paralelos, nao uma hierarquia** - nenhum contem o outro.

| Papel | Pode |
|---|---|
| `VIEWER` | ler catalogo/LGPD/seguranca/operacao (as rotas de gestao exigem OPERADOR ou mais) |
| `OPERADOR` | ler + operar coleta (fontes, agendas, janelas, ambientes, colecoes, sob demanda) |
| `CURADOR` | ler + curar PII (revisar fila, marcar categoria e base legal) |
| `ADMIN` | tudo, incluindo credenciais, parametros, padroes, bases legais e usuarios |

## Convencoes

**Paginacao** - as rotas de lista aceitam `pagina` e `tamanho` e devolvem o envelope:

```json
{ "itens": [...], "total": 1234, "pagina": 1, "tamanho": 50 }
```

**Erros** - corpo `{"detail": "...", "correlacao_id": "..."}`. `detail` e sempre
texto. O **422** pode ser uma regra de negocio ou validacao estrutural; neste segundo
caso o corpo tambem traz `erros` com campo, mensagem e codigo, sem ecoar o valor recebido.

**Correlacao** - toda resposta traz `X-Request-ID`, que amarra log, resposta e a trilha
de auditoria. Envie o seu para rastrear ponta a ponta.

**Sem DELETE** - o padrao do produto e *desativar*, preservando o historico. A unica
excecao e colecao vazia.

## Fonte da verdade

Consumidores de dados (BI, MCP) **nao usam esta API**: leem as views `pub.*` do metastore,
que sao o contrato estavel de consumo.
"""
