"""Contratos HTTP versionados das fontes e token de concorrencia otimista."""
from __future__ import annotations

import re
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator

from .escopo_coleta import EscopoBancos

_TOKEN_FONTE = re.compile(r"^f1:([0-9A-Fa-f]{16})$")


def token_fonte(valor: bytes | bytearray | memoryview | str) -> str:
    """Transforma o ROWVERSION interno no token opaco publicado pela API."""
    if isinstance(valor, str):
        hexadecimal = valor
    else:
        hexadecimal = bytes(valor).hex()
    if not re.fullmatch(r"[0-9A-Fa-f]{16}", hexadecimal):
        raise ValueError("ROWVERSION de fonte invalido")
    return f"f1:{hexadecimal.upper()}"


def rowversion_fonte(token: str) -> bytes:
    """Decodifica um token ja validado pelo modelo de escrita."""
    encontrado = _TOKEN_FONTE.fullmatch(token)
    if encontrado is None:
        raise ValueError("Token de fonte invalido")
    return bytes.fromhex(encontrado.group(1))


def _normalizar_texto(valor):
    return valor.strip() if isinstance(valor, str) else valor


def _normalizar_texto_opcional(valor):
    if not isinstance(valor, str):
        return valor
    normalizado = valor.strip()
    return normalizado or None


class DadosFonte(BaseModel):
    tipo_fonte: str = Field(
        default="SQLSERVER",
        min_length=1,
        max_length=20,
        description="ENGINE da fonte. Nesta versao, somente SQLSERVER e suportado.",
    )
    hospedagem: str | None = Field(
        default=None,
        max_length=20,
        description="Informativo: VM | ON_PREMISE | GERENCIADO | CONTAINER.",
    )
    empresa_id: int | None = Field(default=None, gt=0, le=2147483647)
    localizacao: Literal["CLOUD", "ON_PREMISES"] | None = None
    modelo_servico: Literal["IAAS", "PAAS", "NAO_APLICAVEL"] | None = None

    @field_validator("localizacao", "modelo_servico", mode="before")
    @classmethod
    def normalizar_contexto(cls, valor):
        return (valor.strip().upper() or None) if isinstance(valor, str) else valor

    nome_fonte: str = Field(min_length=1, max_length=128)
    nome_servidor: str = Field(
        min_length=1,
        max_length=256,
        description="OBRIGATORIAMENTE no formato `FQDN,porta`, usando porta TCP fixa.",
    )
    ambiente: str = Field(
        min_length=1,
        max_length=20,
        description="Sigla de um ambiente ativo ja cadastrado em ctrl.Ambiente.",
    )
    descricao: str | None = Field(default=None, max_length=400)
    esta_ativa: bool = True
    colecao_id: int | None = Field(default=None, gt=0)
    credencial_id: int | None = Field(default=None, gt=0)

    @field_validator("tipo_fonte", "nome_fonte", "nome_servidor", "ambiente", mode="before")
    @classmethod
    def normalizar_obrigatorios(cls, valor):
        return _normalizar_texto(valor)

    @field_validator("hospedagem", "descricao", mode="before")
    @classmethod
    def normalizar_opcionais(cls, valor):
        return _normalizar_texto_opcional(valor)


class CorpoFonte(DadosFonte):
    escopo_bancos: EscopoBancos | None = None


class CorpoEditarFonte(DadosFonte):
    versao_esperada: str = Field(
        min_length=19,
        max_length=19,
        pattern=r"^f1:[0-9A-Fa-f]{16}$",
        description="Token opaco devolvido pela ultima leitura da fonte.",
    )


class FonteResumo(BaseModel):
    FonteId: int = Field(gt=0)
    TipoFonte: str
    Hospedagem: str | None
    EmpresaId: int | None = None
    Localizacao: str | None = None
    ModeloServico: str | None = None
    NomeFonte: str
    NomeServidor: str
    Ambiente: str
    Descricao: str | None
    EstaAtiva: bool
    ColecaoId: int | None
    CredencialId: int | None
    versao_fonte: str = Field(pattern=r"^f1:[0-9A-F]{16}$")


class RespostaListaFontes(BaseModel):
    versao_contrato: Literal[2]
    itens: list[FonteResumo]
    total: int = Field(ge=0)


class RespostaFonteConfiguracao(FonteResumo):
    versao_contrato: Literal[2]


class RespostaTesteConexao(BaseModel):
    solicitacao_id: int = Field(gt=0)


class CredencialResumoFonte(BaseModel):
    CredencialId: int = Field(gt=0)
    NomeCredencial: str
    TipoAutenticacao: str
    OrigemSegredo: str
    EstaAtiva: bool


class InstanciaFonte(BaseModel):
    FonteId: int = Field(gt=0)
    NomeFonte: str
    NomeServidor: str
    VersaoProduto: str | None
    NivelProduto: str | None
    Edicao: str | None
    Collation: str | None
    EhClusterizada: bool | None
    HadrHabilitado: bool | None
    Bancos: int = Field(ge=0)
    ColetadoEm: datetime


class BancoFonte(BaseModel):
    NomeBanco: str
    DescricaoEstado: str | None
    ModeloRecuperacao: str | None
    EhSomenteLeitura: bool | None
    EstaCriptografado: bool | None
    UsadoMB: float | None
    TamanhoDadosMB: float | None
    LivreMB: float | None
    MedidoEm: datetime | None


class BancoFonteLeitura(BancoFonte):
    """Projecao RBAC: medidas numericas e identidade de banco preservada."""

    RecursoBancoId: int | None = None


class TesteConexaoFonte(BaseModel):
    Status: str
    SolicitadoEm: datetime
    ConsumidaEm: datetime | None
    ResultadoResumo: str | None


class SaudeDominioFonte(BaseModel):
    Dominio: str
    IniciadoEm: datetime | None
    DuracaoSegundos: int | None
    LinhasColetadas: int | None
    LinhasDescartadas: int | None
    UltimoStatus: str | None
    UltimaTentativaEm: datetime | None


class RespostaDetalheFonte(RespostaFonteConfiguracao):
    credencial: CredencialResumoFonte | None
    instancia: InstanciaFonte | None
    bancos: list[BancoFonte]
    teste_conexao: TesteConexaoFonte | None
    saude_por_dominio: list[SaudeDominioFonte]
