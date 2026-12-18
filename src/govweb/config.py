"""Configuracao do govweb-api (env GOVWEB_*)."""
from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

MAX_TOLERANCIA_ATRASO_MIN = 525_600


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="GOVWEB_", extra="ignore", hide_input_in_errors=True)

    # Banco (metastore)
    db_server: str = "sqlserver"
    db_database: str = "DataGovernance"
    odbc_driver: str = "ODBC Driver 18 for SQL Server"
    trust_server_cert: bool = True      # lab/self-signed; prod com cert valido -> false
    query_timeout: int = 30             # nenhuma tela pendura o banco

    # Limite por processo, aplicado no inicio do servico; nao enfileira calculos.
    insights_resumo_max_concorrentes: int = Field(default=2, ge=1)

    # Identidade SQL do backend (lab: login SQL; prod: 'entra' = Managed Identity)
    auth_mode_db: Literal["sql", "entra"] = "sql"
    sql_user: str = "usr_farol_web"
    sql_password: str = ""

    # Autenticacao dos USUARIOS da UI
    #   oidc = sessao do backend: SSO configuravel no portal e administrador local
    #   dev  = laboratorio explicito: headers X-Dev-Email / X-Dev-Papel do BFF
    # Sem default: fora do Compose, esquecer esta decisao nao pode habilitar o
    # modo de laboratorio silenciosamente.
    auth_mode: Literal["dev", "oidc"]

    # Limites da instalacao; o painel HTTP nao pode relaxa-los.
    public_origin: str = ""
    sso_key: SecretStr = SecretStr("")
    bff_key: SecretStr = SecretStr("")
    # Chave exclusiva do acesso de emergencia; vazia desabilita o fluxo local.
    local_auth_key: SecretStr = SecretStr("")
    sso_allowed_hosts: tuple[str, ...] = ()
    sso_allowed_ports: tuple[int, ...] = (443,)
    sso_private_networks: tuple[str, ...] = ()
    sso_ca_file: str | None = None

    @field_validator("sso_ca_file", mode="before")
    @classmethod
    def ca_opcional(cls, valor):
        return None if valor == "" else valor

    @model_validator(mode="after")
    def validar_oidc(self):
        if self.auth_mode != "oidc":
            return self
        from urllib.parse import urlsplit

        from cryptography.fernet import Fernet

        from .oidc_rede import PoliticaRedeOidc

        origem = urlsplit(self.public_origin)
        host = origem.hostname or ""
        host = "[" + host + "]" if ":" in host else host
        canonical = "https://" + host + (":" + str(origem.port) if origem.port not in {None, 443} else "")
        if (self.public_origin != canonical or not self.public_origin.isascii()
                or origem.scheme != "https" or not origem.hostname or origem.username is not None
                or origem.password is not None or origem.path or origem.query or origem.fragment
                or any(ord(c) <= 32 for c in self.public_origin) or chr(92) in self.public_origin
                or "#" in self.public_origin or "?" in self.public_origin or origem.port == 0):
            raise ValueError("OIDC exige origem publica HTTPS exata, sem caminho ou barra final")
        chave = self.sso_key.get_secret_value()
        try:
            Fernet(chave)
        except (ValueError, TypeError) as exc:
            raise ValueError("OIDC exige chave Fernet propria") from exc
        # Rotacao mantem mais de uma chave de fontes. Nenhum membro do keyring
        # pode ser reutilizado pela autenticacao, inclusive a chave anterior.
        chaves_fontes = {self.cred_key, *(parte.strip() for parte in self.cred_key.split(",") if parte.strip())}
        if chave in chaves_fontes:
            raise ValueError("A chave SSO deve ser distinta da chave de fontes")
        canal = self.bff_key.get_secret_value()
        if (len(canal) < 43 or len(canal) > 256 or not canal.isascii()
                or any(ord(c) <= 32 for c in canal) or canal in {chave, *chaves_fontes}):
            raise ValueError("OIDC exige chave aleatoria propria para o canal BFF")
        PoliticaRedeOidc(self.sso_allowed_hosts, self.sso_allowed_ports, self.sso_private_networks)
        return self

    # Credenciais de fonte (sql/17): a MESMA chave Fernet do coletor
    # (GOV_CRED_KEY). O backend so CIFRA no cadastro - nunca decifra
    # (nem teria como ler: DENY SELECT na coluna do segredo, sql/32).
    cred_key: str = ""

    log_level: str = "INFO"

    # Nome deliberadamente compartilhado com o coletor: uma unica fonte de
    # configuracao governa alerta operacional e projecao HTTP das agendas.
    tolerancia_atraso_min: int = Field(
        default=30,
        ge=0,
        le=MAX_TOLERANCIA_ATRASO_MIN,
        validation_alias="GOV_TOLERANCIA_ATRASO_MIN",
    )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
