"""Entrada de segredo operacional: testes unitarios sem metastore ou provedor."""
import json
import os
from types import SimpleNamespace

import pytest

from govweb import acesso_operacional as op

VARIAVEL = "FAROL_TESTE_SEGREDO_CLI"
SEGREDO = "valor-sintetico-privado"
TENANT = "11111111-1111-4111-8111-111111111111"
CLIENTE = "22222222-2222-4222-8222-222222222222"


@pytest.mark.parametrize("valor", [None, "", "   "])
def test_variavel_ausente_ou_vazia_e_recusada_sem_echo(monkeypatch, capsys, valor):
    monkeypatch.delenv(VARIAVEL, raising=False)
    if valor is not None:
        monkeypatch.setenv(VARIAVEL, valor)
    with pytest.raises(ValueError, match="ausente ou vazia") as erro:
        op.segredo_preparacao(VARIAVEL)
    assert VARIAVEL not in os.environ
    assert VARIAVEL not in str(erro.value)
    assert capsys.readouterr() == ("", "")


def test_segredo_do_ambiente_e_consumido_sem_normalizar_ou_imprimir(monkeypatch, capsys):
    valor = "  " + SEGREDO + "  "
    monkeypatch.setenv(VARIAVEL, valor)
    assert op.segredo_preparacao(VARIAVEL) == valor
    assert VARIAVEL not in os.environ
    with pytest.raises(ValueError, match="ausente ou vazia"):
        op.segredo_preparacao(VARIAVEL)
    assert capsys.readouterr() == ("", "")


def test_sem_opcao_preserva_prompt_oculto(monkeypatch):
    chamadas = []
    monkeypatch.setattr(op, "entrada_oculta", lambda mensagem: chamadas.append(mensagem) or SEGREDO)
    assert op.segredo_preparacao(None) == SEGREDO
    assert chamadas == ["Segredo do cliente OIDC (entrada oculta): "]


def test_nome_invalido_nao_e_refletido(monkeypatch):
    with pytest.raises(ValueError) as erro:
        op.segredo_preparacao("valor privado!")
    assert "valor privado!" not in str(erro.value)


def test_arquivo_de_secret_exige_caminho_absoluto_e_preserva_valor(tmp_path, capsys):
    arquivo = tmp_path / "entra-client-secret"
    arquivo.write_text(SEGREDO, encoding="utf-8")
    assert op.segredo_preparacao(None, str(arquivo)) == SEGREDO
    with pytest.raises(ValueError, match="caminho absoluto"):
        op.segredo_preparacao(None, "segredo-relativo")
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize(
    "autor,origem",
    [("operacao:abc", "OPERACAO"), ("operacional:abc", "OPERACAO"), ("farol:pessoa", "PAINEL")],
)
def test_origem_da_revisao_distingue_operacao_do_painel(autor, origem):
    assert op.oidc._origem_cadastro(autor) == origem


@pytest.mark.parametrize("falhar,dry_run", [(False, False), (True, False), (False, True)])
def test_preparar_usa_env_sem_tty_e_nao_expoe_segredo(monkeypatch, capsys, falhar, dry_run):
    monkeypatch.setenv(VARIAVEL, SEGREDO)
    settings = SimpleNamespace(sso_key=SimpleNamespace(get_secret_value=lambda: "chave-sintetica"))
    monkeypatch.setattr(op, "get_settings", lambda: settings)
    monkeypatch.setattr(op, "validar_configuracao_operacional", lambda: settings)
    monkeypatch.setattr(op, "configuracao_rede", lambda: (SimpleNamespace(validar_url=lambda u: u), None))
    monkeypatch.setattr(op.oidc_fluxo, "descobrir", lambda *a, **k: None)
    monkeypatch.setattr(op.auditoria, "registrar", lambda *a, **k: None)
    monkeypatch.setattr(op, "entrada_oculta", lambda *a: pytest.fail("nao deve pedir terminal"))
    recebidos = []

    def criar(config, segredo, **kwargs):
        recebidos.append(segredo)
        assert VARIAVEL not in os.environ
        if falhar:
            raise ValueError(SEGREDO)
        return {"revisao_id": 1, "versao": 1}

    monkeypatch.setattr(op.oidc, "criar_revisao", criar)
    args = ["preparar", "--nome", "Teste", "--issuer", "https://idp.invalid",
            "--client-id", "cliente", "--versao-esperada", "0", "--operador", "Operador",
            "--motivo", "Teste", "--segredo-env", VARIAVEL]
    if dry_run:
        args.append("--dry-run")
    assert op.main(args) == (1 if falhar else 0)
    saida = capsys.readouterr()
    assert SEGREDO not in saida.out + saida.err
    assert recebidos == ([] if dry_run else [SEGREDO])
    assert (VARIAVEL in os.environ) is dry_run


def _entra_env(monkeypatch, tmp_path):
    arquivo = tmp_path / "entra-client-secret"
    arquivo.write_text(SEGREDO, encoding="utf-8")
    monkeypatch.setenv("FAROL_ENTRA_TENANT_ID", TENANT)
    monkeypatch.setenv("FAROL_ENTRA_CLIENT_ID", CLIENTE)
    monkeypatch.setenv("FAROL_ENTRA_OPERADOR", "Pipeline de homologacao")
    monkeypatch.setenv("FAROL_ENTRA_MOTIVO", "Teste controlado")
    monkeypatch.setenv("FAROL_ENTRA_CLIENT_SECRET_FILE", str(arquivo))
    return arquivo


def _entra_dependencias(monkeypatch):
    settings = SimpleNamespace(sso_key=SimpleNamespace(get_secret_value=lambda: "chave-sintetica"))
    monkeypatch.setattr(op, "validar_configuracao_operacional", lambda: settings)
    monkeypatch.setattr(op, "configuracao_rede", lambda: (SimpleNamespace(validar_url=lambda u: u), None))
    monkeypatch.setattr(op.oidc_fluxo, "descobrir", lambda *a, **k: None)
    monkeypatch.setattr(op.auditoria, "registrar", lambda *a, **k: None)
    return settings


def test_preparar_entra_sem_secret_falha_sem_pedir_terminal(monkeypatch, tmp_path, capsys):
    _entra_env(monkeypatch, tmp_path)
    monkeypatch.delenv("FAROL_ENTRA_CLIENT_SECRET_FILE")
    monkeypatch.delenv("FAROL_ENTRA_CLIENT_SECRET", raising=False)
    _entra_dependencias(monkeypatch)
    monkeypatch.setattr(op, "entrada_oculta", lambda *a: pytest.fail("nao deve pedir terminal"))
    assert op.main(["preparar-entra-env"]) == 1
    saida = capsys.readouterr()
    assert SEGREDO not in saida.out + saida.err


def test_preparar_entra_secret_cria_candidata_sem_ativar_ou_expor(monkeypatch, tmp_path, capsys):
    _entra_env(monkeypatch, tmp_path)
    _entra_dependencias(monkeypatch)
    monkeypatch.setattr(op.oidc, "ler_configuracao", lambda: {
        "versao": 7, "ativa": None, "candidata": None,
    })
    recebidos = []

    def criar(config, segredo, **kwargs):
        recebidos.append((config, segredo, kwargs))
        return {"revisao_id": 8, "versao": 8}

    monkeypatch.setattr(op.oidc, "criar_revisao", criar)
    assert op.main(["preparar-entra-env"]) == 0
    saida = capsys.readouterr()
    assert SEGREDO not in saida.out + saida.err
    resultado = json.loads(saida.out)
    assert resultado == {"revisao_id": 8, "versao": 8, "estado": "candidata", "alterada": True}
    config, segredo, kwargs = recebidos[0]
    assert config.issuer == f"https://login.microsoftonline.com/{TENANT}/v2.0"
    assert config.client_id == CLIENTE and config.nome == "Microsoft Entra ID"
    assert segredo == SEGREDO and kwargs["versao_esperada"] == 7


def test_preparar_entra_repetido_reaproveita_candidata(monkeypatch, tmp_path, capsys):
    _entra_env(monkeypatch, tmp_path)
    _entra_dependencias(monkeypatch)
    config = op.oidc.ConfiguracaoOidc(
        "Microsoft Entra ID", f"https://login.microsoftonline.com/{TENANT}/v2.0", CLIENTE,
    )
    monkeypatch.setattr(op.oidc, "ler_configuracao", lambda: {
        "versao": 8, "ativa": None, "candidata": {"revisao_id": 8},
    })
    monkeypatch.setattr(
        op.oidc, "obter_material_login",
        lambda *a, **k: SimpleNamespace(configuracao=config, segredo=SEGREDO),
    )
    monkeypatch.setattr(op.oidc, "criar_revisao", lambda *a, **k: pytest.fail("nao deve duplicar"))
    assert op.main(["preparar-entra-env"]) == 0
    saida = capsys.readouterr()
    assert SEGREDO not in saida.out + saida.err
    assert json.loads(saida.out) == {
        "estado": "candidata", "alterada": False, "revisao_id": 8, "versao": 8,
    }


def test_preparar_entra_nao_substitui_candidata_diferente_sem_opcao(monkeypatch, tmp_path, capsys):
    _entra_env(monkeypatch, tmp_path)
    _entra_dependencias(monkeypatch)
    outra = op.oidc.ConfiguracaoOidc(
        "Outro provedor", "https://id.example.invalid/tenant", "outro-cliente",
    )
    monkeypatch.setattr(op.oidc, "ler_configuracao", lambda: {
        "versao": 8, "ativa": None, "candidata": {"revisao_id": 8},
    })
    monkeypatch.setattr(
        op.oidc, "obter_material_login",
        lambda *a, **k: SimpleNamespace(configuracao=outra, segredo="outro-segredo"),
    )
    monkeypatch.setattr(op.oidc, "criar_revisao", lambda *a, **k: pytest.fail("nao deve substituir"))
    assert op.main(["preparar-entra-env"]) == 4
    saida = capsys.readouterr()
    assert SEGREDO not in saida.out + saida.err
    assert "alteradas" in saida.err
