"""Diagnostico por etapa sem segredos; nenhuma conexao SQL ou IdP."""
from types import SimpleNamespace
from urllib.parse import urlencode

import pyodbc
import pytest

from govweb import acesso_operacional as op

CALLBACK = "https://farol.invalid/auth/oidc/operacional"
STATE = "s" * 43
ISSUER = "https://idp.invalid"
PRIVADO = "codigo-credencial-claims-privados"
URL = CALLBACK + "?" + urlencode({"state": STATE, "code": PRIVADO})


@pytest.mark.parametrize("prefixo,sufixo", [("", ""), ("  ", " "), ("\r\n\t", "\t\n ")])
def test_retorno_aceita_somente_whitespace_exterior(prefixo, sufixo):
    assert op.validar_retorno(prefixo + URL + sufixo, CALLBACK, STATE, ISSUER) == PRIVADO


def test_codigo_urlencoded_e_preservado_sem_strip_ou_reparo():
    codigo = " codigo+com/partes= "
    url = CALLBACK + "?" + urlencode({"state": STATE, "code": codigo})
    assert op.validar_retorno(url, CALLBACK, STATE, ISSUER) == codigo


@pytest.mark.parametrize("retorno,codigo", [
    ("[abrir](" + URL + ")", op.CodigoOperacional.RETORNO_FORMATO),
    ("`" + URL + "`", op.CodigoOperacional.RETORNO_FORMATO),
    ("```\n" + URL + "\n```", op.CodigoOperacional.RETORNO_FORMATO),
    ("<" + URL + ">", op.CodigoOperacional.RETORNO_FORMATO),
    (URL.replace("?", "?\r\n"), op.CodigoOperacional.RETORNO_FORMATO),
    (URL.replace(STATE, "x" * 43), op.CodigoOperacional.RETORNO_STATE),
    (URL.replace("farol.invalid", "outro.invalid"), op.CodigoOperacional.RETORNO_ORIGEM),
    (URL + "&code=outro", op.CodigoOperacional.RETORNO_FORMATO),
    (URL + "&state=" + STATE, op.CodigoOperacional.RETORNO_FORMATO),
    (CALLBACK + "?error=" + PRIVADO, op.CodigoOperacional.RETORNO_PROVEDOR),
    (URL + "&iss=https://outro.invalid", op.CodigoOperacional.RETORNO_PROVEDOR),
    (URL.replace(PRIVADO, "%FF"), op.CodigoOperacional.RETORNO_FORMATO),
])
def test_retorno_invalido_expoe_apenas_classe_fixa(retorno, codigo):
    with pytest.raises(op.RetornoOperacionalInvalido) as erro:
        op.validar_retorno(retorno, CALLBACK, STATE, ISSUER)
    assert erro.value.codigo == codigo
    assert str(erro.value) == codigo.value
    assert PRIVADO not in str(erro.value) and STATE not in str(erro.value)


@pytest.mark.parametrize("etapa,origem,codigo", [
    (op.EtapaOperacional.RETORNO, op.RetornoOperacionalInvalido(op.CodigoOperacional.RETORNO_STATE),
     op.CodigoOperacional.RETORNO_STATE),
    (op.EtapaOperacional.CONSUMO, op.oidc.FluxoOidcInvalido(PRIVADO),
     op.CodigoOperacional.TRANSACAO_INDISPONIVEL),
    (op.EtapaOperacional.TROCA_OIDC, op.oidc_fluxo.FalhaOidc(PRIVADO),
     op.CodigoOperacional.LOGIN_OIDC_INVALIDO),
    (op.EtapaOperacional.IDENTIDADE, pyodbc.ProgrammingError("42000", PRIVADO),
     op.CodigoOperacional.PERSISTENCIA_FALHOU),
    (op.EtapaOperacional.PERMISSOES, PermissionError(PRIVADO),
     op.CodigoOperacional.ACESSO_RECUSADO),
    (op.EtapaOperacional.PROVA, ValueError(PRIVADO),
     op.CodigoOperacional.DADOS_INVALIDOS),
    (op.EtapaOperacional.ATIVACAO, op.acl.UltimoAdministradorError(PRIVADO),
     op.CodigoOperacional.ADMIN_PERMANENTE_AUSENTE),
    (op.EtapaOperacional.ATIVACAO, RuntimeError(PRIVADO),
     op.CodigoOperacional.ERRO_INTERNO),
])
def test_etapa_e_classe_sao_identificadas_sem_texto_externo(etapa, origem, codigo):
    with pytest.raises(op.FalhaOperacional) as erro:
        with op.etapa_operacional(etapa):
            raise origem
    assert erro.value.etapa == etapa and erro.value.codigo == codigo
    assert PRIVADO not in str(erro.value)


@pytest.mark.parametrize("tipo", [op.oidc.TransicaoOidcOcupada, op.oidc.VersaoOidcDivergente, EOFError])
def test_drenagem_cas_e_cancelamento_preservam_contrato(tipo):
    with pytest.raises(tipo):
        with op.etapa_operacional(op.EtapaOperacional.ATIVACAO):
            raise tipo(PRIVADO)


def test_cli_imprime_etapa_e_codigo_sem_exceptionstr(monkeypatch, capsys):
    monkeypatch.setattr(op, "get_settings", lambda: SimpleNamespace())
    monkeypatch.setattr(op, "validar_configuracao_operacional", lambda: SimpleNamespace())
    def falhar(*args, **kwargs):
        with op.etapa_operacional(op.EtapaOperacional.CONSUMO):
            raise pyodbc.ProgrammingError("42000", PRIVADO)
    monkeypatch.setattr(op, "testar_e_ativar", falhar)
    args = ["testar-ativar", "--revisao", "1", "--versao-esperada", "1",
            "--operador", "Operador", "--motivo", "Teste"]
    assert op.main(args) == 1
    saida = capsys.readouterr()
    assert "Etapa: CONSUMO; codigo: PERSISTENCIA_FALHOU" in saida.err
    assert PRIVADO not in saida.out + saida.err
    assert "Traceback" not in saida.out + saida.err


@pytest.mark.parametrize("retorno,codigo", [
    ("[retorno](" + URL + ")", op.CodigoOperacional.RETORNO_FORMATO),
    (URL.replace(STATE, "x" * 43), op.CodigoOperacional.RETORNO_STATE),
])
def test_fluxo_identifica_retorno_ruim_antes_de_consumir(monkeypatch, retorno, codigo):
    settings = SimpleNamespace(sso_key=SimpleNamespace(get_secret_value=lambda: "sintetica"),
                               public_origin="https://farol.invalid")
    monkeypatch.setattr(op, "validar_configuracao_operacional", lambda: settings)
    monkeypatch.setattr(op.oidc, "verificar_transicao_execucao", lambda: None)
    monkeypatch.setattr(op, "configuracao_rede", lambda: (SimpleNamespace(validar_url=lambda u: u), None))
    monkeypatch.setattr(op.oidc, "ler_configuracao", lambda: {"versao": 1})
    material = SimpleNamespace(configuracao=SimpleNamespace(issuer=ISSUER))
    monkeypatch.setattr(op.oidc, "obter_material_login", lambda *a, **k: material)
    monkeypatch.setattr(op.oidc_fluxo, "descobrir", lambda *a, **k: object())
    monkeypatch.setattr(op.oidc, "criar_transacao", lambda *a, **k: SimpleNamespace(state=STATE))
    monkeypatch.setattr(op.oidc_fluxo, "criar_url_login", lambda *a, **k: "https://idp.invalid/auth")
    monkeypatch.setattr(op.oidc, "consumir_transacao", lambda *a, **k: pytest.fail("Nao deve consumir retorno ruim"))
    monkeypatch.setattr(op.oidc_fluxo, "concluir_login", lambda *a, **k: pytest.fail("Nao deve trocar codigo"))
    monkeypatch.setattr(op, "conceder_administracao_verificada", lambda *a, **k: pytest.fail("Nao deve provisionar"))
    args = SimpleNamespace(revisao=1, versao_esperada=1, operador="Operador")
    with pytest.raises(op.FalhaOperacional) as erro:
        op.testar_e_ativar(args, receber_retorno=lambda: retorno, apresentar=lambda m: None)
    assert erro.value.etapa == op.EtapaOperacional.RETORNO
    assert erro.value.codigo == codigo
    assert PRIVADO not in str(erro.value)


@pytest.mark.parametrize("codigo,orientacao", [
    (op.CodigoOperacional.ADMIN_PERMANENTE_AUSENTE, "Garanta uma pessoa ativa com acesso direto de administrador global, sem expiracao"),
    (op.CodigoOperacional.RETORNO_FORMATO, "Copie a URL inteira diretamente da barra do navegador, sem Markdown"),
    (op.CodigoOperacional.RETORNO_STATE, "Use o retorno do teste atual"),
    (op.CodigoOperacional.TRANSACAO_INDISPONIVEL, "Inicie um novo teste; o retorno anterior nao pode ser reutilizado"),
])
def test_cli_orienta_por_classe_fixa_sem_repetir_material(monkeypatch, capsys, codigo, orientacao):
    monkeypatch.setattr(op, "get_settings", lambda: SimpleNamespace())
    monkeypatch.setattr(op, "validar_configuracao_operacional", lambda: SimpleNamespace())
    def falhar(*args, **kwargs):
        raise op.FalhaOperacional(op.EtapaOperacional.RETORNO, codigo)
    monkeypatch.setattr(op, "testar_e_ativar", falhar)
    args = ["testar-ativar", "--revisao", "1", "--versao-esperada", "1",
            "--operador", "Operador", "--motivo", "Teste"]
    assert op.main(args) == 1
    saida = capsys.readouterr()
    assert orientacao in saida.err
    assert PRIVADO not in saida.out + saida.err and STATE not in saida.out + saida.err
