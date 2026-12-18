"""Provas operacionais: retorno vinculado e provisionamento explicito."""
from argparse import Namespace
from datetime import UTC, datetime, timedelta
from urllib.parse import urlencode
from uuid import uuid4

import conftest
import pytest

from govweb import acesso_operacional as op
from govweb import acesso_repositorio as acl
from govweb import oidc_repositorio as oidc
from govweb.db import cursor, transacao
from govweb.identidade_repositorio import registrar_identidade_verificada
from govweb.oidc_fluxo import IdentidadeOidcVerificada

CALLBACK = "https://farol.invalid/auth/oidc/operacional"


def identidade(**kwargs):
    return IdentidadeOidcVerificada(
        kwargs.get("issuer", "https://idp.invalid/" + uuid4().hex),
        kwargs.get("subject", "admin"),
        "Conta comprovada",
        kwargs.get("expira_em", datetime.now(UTC) + timedelta(minutes=5)),
        kwargs.get("claims", {}),
    )


def test_retorno_operacional_exige_endereco_state_e_codigo_unicos():
    state = oidc.gerar_token()
    url = CALLBACK + "?" + urlencode({"code": "codigo", "state": state, "iss": "https://idp.invalid"})
    assert op.validar_retorno(url, CALLBACK, state, "https://idp.invalid") == "codigo"
    invalidos = [
        url.replace("farol.invalid", "evil.invalid"),
        url + "&code=segundo",
        url + "&state=" + state,
        url.replace(state, oidc.gerar_token()),
        url + "#fragmento",
        url.replace("https://farol.invalid", "http://farol.invalid"),
        url + "&error=login_required",
        url.replace("code=codigo", "code="),
        url.replace("idp.invalid", "outro.invalid"),
    ]
    for invalido in invalidos:
        with pytest.raises(ValueError):
            op.validar_retorno(invalido, CALLBACK, state, "https://idp.invalid")


def test_provisionamento_explicito_nao_restabelece_grants_revogados():
    prova = identidade()
    autor = op.autor_operacional("Operador teste")
    pessoa = op.conceder_administracao_verificada(prova, autor=autor, motivo="Primeiro administrador")
    snapshot = acl.carregar_politica(pessoa)
    grant = snapshot.atribuicoes[0]["AtribuicaoId"]
    # Estado de entrada do teste de recuperacao, preparado como DBA descartavel.
    with conftest._connect(conftest.TEST_DB) as conn:
        cur = conn.cursor()
        cur.execute("UPDATE web.AtribuicaoAcesso SET RevogadaEm=SYSUTCDATETIME() WHERE AtribuicaoId=?", grant)
        cur.execute("UPDATE web.PoliticaAcesso SET Revisao=Revisao+1 WHERE PoliticaId=1")
    op.conceder_administracao_verificada(prova, autor=autor, motivo="Recuperacao explicitamente solicitada")
    atual = acl.carregar_politica(pessoa)
    assert len(atual.atribuicoes) == 1 and atual.atribuicoes[0]["AtribuicaoId"] != grant
    with cursor() as cur:
        assert cur.execute(
            "SELECT RevogadaEm FROM web.AtribuicaoAcesso WHERE AtribuicaoId=?", grant,
        ).fetchval() is not None
        assert cur.execute(
            "SELECT COUNT(*) FROM web.AuditoriaAcao WHERE Acao='SSO_CONCEDER_ADMIN_OPERACIONAL' "
            "AND EntidadeId=?", str(atual.atribuicoes[0]["AtribuicaoId"]),
        ).fetchval() == 1


def test_prova_vencida_nao_concede_e_pessoa_inativa_nao_reativa():
    autor = op.autor_operacional("Operador teste")
    prova = identidade(expira_em=datetime.now(UTC) - timedelta(seconds=1))
    with pytest.raises(ValueError, match="vencida"):
        op.conceder_administracao_verificada(prova, autor=autor, motivo="Expiracao")
    prova = identidade()
    pessoa = registrar_identidade_verificada(prova.issuer, prova.subject)
    with conftest._connect(conftest.TEST_DB) as conn:
        cur = conn.cursor()
        cur.execute("UPDATE web.Pessoa SET Ativa=0 WHERE PessoaId=?", pessoa)
        cur.execute("UPDATE web.PoliticaAcesso SET Revisao=Revisao+1 WHERE PoliticaId=1")
    with pytest.raises(ValueError, match="inativa"):
        op.conceder_administracao_verificada(prova, autor=autor, motivo="Nao reativar")
    assert not acl.carregar_politica(pessoa).pessoa_ativa


def test_ativacao_operacional_avalia_grants_reais_e_autor():
    prova = identidade()
    autor = op.autor_operacional("Operador")
    pessoa = registrar_identidade_verificada(prova.issuer, prova.subject)
    candidato = {"pessoa_id": pessoa, "issuer": prova.issuer, "claims": {"roles": ["admin"]},
                 "revisao_acl": acl.carregar_politica(pessoa).revisao, "valida_ate": prova.expira_em}
    with transacao() as cur, pytest.raises(PermissionError):
        op.validar_administrador_operacional(autor)(cur, autor, candidato)
    op.conceder_administracao_verificada(prova, autor=autor, motivo="Prova de administrador")
    candidato["revisao_acl"] = acl.carregar_politica(pessoa).revisao
    with transacao() as cur:
        op.validar_administrador_operacional(autor)(cur, autor, candidato)
    with transacao() as cur, pytest.raises(PermissionError):
        op.validar_administrador_operacional(autor)(cur, op.autor_operacional("Outro"), candidato)


def test_cli_nao_aceita_token_nem_segredo_em_argumento():
    parser = op.parser()
    for flag in ("--id-token", "--client-secret", "--codigo"):
        with pytest.raises(SystemExit):
            parser.parse_args(["testar-ativar", "--revisao", "1", "--versao-esperada", "1",
                               "--operador", "Operador", "--motivo", "Teste", flag, "segredo"])


def test_callback_so_consome_antes_da_troca(monkeypatch):
    events = []
    monkeypatch.setattr(oidc, "verificar_transicao_execucao", lambda: None)
    prova = identidade()
    config = oidc.ConfiguracaoOidc("Teste", prova.issuer, "cliente")
    material = oidc.MaterialLogin(1, config, "sintetico")
    vinculo = oidc.gerar_token()
    inicio = Namespace(state=oidc.gerar_token())
    monkeypatch.setattr(op, "validar_configuracao_operacional", lambda: Namespace(
        sso_key=Namespace(get_secret_value=lambda: "nao-usada"), public_origin="https://farol.invalid",
    ))
    monkeypatch.setattr(op, "configuracao_rede", lambda: (Namespace(validar_url=lambda u: u), None))
    monkeypatch.setattr(oidc, "ler_configuracao", lambda: {"versao": 1})
    monkeypatch.setattr(oidc, "obter_material_login", lambda *a, **k: material)
    monkeypatch.setattr(oidc, "gerar_token", lambda: vinculo)
    monkeypatch.setattr(oidc, "criar_transacao", lambda *a, **k: inicio)
    monkeypatch.setattr(op.oidc_fluxo, "descobrir", lambda *a, **k: object())
    monkeypatch.setattr(op.oidc_fluxo, "criar_url_login", lambda *a, **k: "https://idp.invalid/auth")
    def consumir(*a, **k):
        events.append("consumido")
        return object()
    def falhar_troca(*a, **k):
        assert events == ["consumido"]
        events.append("troca")
        raise ValueError("Prova invalida")
    monkeypatch.setattr(oidc, "consumir_transacao", consumir)
    monkeypatch.setattr(op.oidc_fluxo, "concluir_login", falhar_troca)
    args = Namespace(revisao=1, versao_esperada=1, operador="Operador",
                     motivo="Teste", conceder_admin=True)
    retorno = CALLBACK + "?" + urlencode({"state": inicio.state, "code": "codigo"})
    with pytest.raises(op.FalhaOperacional) as erro:
        op.testar_e_ativar(args, receber_retorno=lambda: retorno, apresentar=lambda s: None)
    assert erro.value.etapa == op.EtapaOperacional.TROCA_OIDC
    assert erro.value.codigo == op.CodigoOperacional.DADOS_INVALIDOS
    assert "Prova invalida" not in str(erro.value)
    assert events == ["consumido", "troca"]
