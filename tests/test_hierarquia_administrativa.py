"""Hierarquia local com sessoes reais e grants minimos em SQL descartavel."""
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

import conftest
import pytest
from fastapi.testclient import TestClient
from test_local_repositorio import criar
from test_local_repositorio import local as local

from govweb import acesso_repositorio as acl
from govweb import config
from govweb import hierarquia_administrativa as h
from govweb import oidc_repositorio as oidc
from govweb.acesso_http import politica_de_snapshot
from govweb.db import cursor
from govweb.identidade import Usuario
from govweb.identidade_repositorio import registrar_identidade_verificada
from govweb.main import app
from govweb.oidc_runtime import usuario_de_sessao
from govweb.seguranca import obter_usuario_atual

BASE = "/api/admin/permissoes"
pytestmark = pytest.mark.usefixtures("admissao_oidc_isolada")


def revisao():
    with cursor() as cur:
        return int(cur.execute("SELECT Revisao FROM web.PoliticaAcesso WHERE PoliticaId=1").fetchval())


def pessoa():
    return registrar_identidade_verificada("https://idp.exemplo.invalid/" + uuid4().hex, "pessoa")


def ator_global(pessoa_id):
    return Usuario("Global de teste", "ADMIN", "farol:" + pessoa_id, pessoa_id=pessoa_id,
                   politica=politica_de_snapshot(acl.carregar_politica(pessoa_id)))


def proprietario(conta):
    with cursor() as cur:
        from govweb.local_repositorio import obter_sessao_no_cursor
        sessao = obter_sessao_no_cursor(cur, conta.session_token)
        return usuario_de_sessao(cur, sessao, referencia_local=conta.session_token)


@pytest.fixture
def cenario(local):
    conta = criar(local)
    dono = proprietario(conta)
    pares = [pessoa(), pessoa()]
    grants = []
    for pessoa_id in pares:
        grants.append(acl.criar_atribuicao(
            "ADMINISTRADOR", "GLOBAL", ator=proprietario(conta),
            pessoa_id=pessoa_id, revisao_esperada=revisao())["AtribuicaoId"])
    yield SimpleNamespace(conta=conta, dono=dono.pessoa_id, pares=pares, grants=grants)
    # Remove filhos sinteticos antes da fixture local retirar os grants pais.
    # Sao pessoas exclusivas deste cenario; nunca usa o metastore do laboratorio.
    with conftest._connect(conftest.TEST_DB) as conn:
        cur = conn.cursor()
        for ident in pares:
            cur.execute("UPDATE web.AtribuicaoAcesso SET AutoridadeId=NULL WHERE ConcedidaPorPessoaId=?", ident)
            cur.execute("DELETE web.AtribuicaoAcesso WHERE ConcedidaPorPessoaId=?", ident)


@pytest.mark.parametrize("mudanca", ["revogar", "conceder", "desativar", "reativar"])
def test_global_nao_altera_hierarquia_nem_estado_de_pessoas(cenario, mudanca):
    global_ = ator_global(cenario.pares[0])
    antes = revisao()
    args = {"ator": global_, "revisao_esperada": antes, "correlacao_id": "ids02-" + uuid4().hex}
    alvo = pessoa() if mudanca == "conceder" else cenario.pares[1]
    chamadas = {
        "revogar": lambda: acl.revogar_atribuicao(cenario.grants[1], **args),
        "conceder": lambda: acl.criar_atribuicao("ADMINISTRADOR", "GLOBAL", pessoa_id=alvo, **args),
        "desativar": lambda: acl.mudar_estado_pessoa(alvo, False, **args),
        "reativar": lambda: acl.mudar_estado_pessoa(alvo, True, **args),
    }
    with pytest.raises(h.ProprietarioNecessarioError):
        chamadas[mudanca]()
    assert revisao() == antes
    with cursor() as cur:
        assert cur.execute("SELECT COUNT(*) FROM web.AuditoriaAcao WHERE CorrelacaoId=?", args["correlacao_id"]).fetchval() == 0


@pytest.mark.parametrize("modificacao", ["grupo", "membro", "vincular", "revogar_vinculo"])
@pytest.mark.parametrize("grupo_ativo", [True, False])
def test_grupo_global_mesmo_inativo_protege_caminhos_indiretos(cenario, modificacao, grupo_ativo):
    gid = acl.criar_grupo("ids02-" + uuid4().hex, ator=proprietario(cenario.conta),
                          revisao_esperada=revisao())["GrupoId"]
    acl.criar_atribuicao("ADMINISTRADOR", "GLOBAL", grupo_id=gid,
                         ator=proprietario(cenario.conta), revisao_esperada=revisao())
    vid = acl.vincular_grupo_oidc(gid, "https://idp.exemplo.invalid", "roles", "admin",
                                  ator=proprietario(cenario.conta), revisao_esperada=revisao())["VinculoId"]
    if not grupo_ativo:
        acl.mudar_estado_grupo(gid, False, ator=proprietario(cenario.conta), revisao_esperada=revisao())
    args = {"ator": ator_global(cenario.pares[0]), "revisao_esperada": revisao()}
    chamadas = {
        "grupo": lambda: acl.mudar_estado_grupo(gid, not grupo_ativo, **args),
        "membro": lambda: acl.mudar_membro(gid, cenario.pares[1], True, **args),
        "vincular": lambda: acl.vincular_grupo_oidc(gid, "https://idp.exemplo.invalid", "roles", "outro", **args),
        "revogar_vinculo": lambda: acl.revogar_vinculo_oidc(vid, **args),
    }
    with pytest.raises(h.ProprietarioNecessarioError):
        chamadas[modificacao]()
    assert revisao() == args["revisao_esperada"]


def test_global_conserva_gestao_de_grupo_comum_e_grants_de_dados(cenario):
    gid = acl.criar_grupo("comum-" + uuid4().hex, ator=ator_global(cenario.pares[0]),
                          revisao_esperada=revisao())["GrupoId"]
    acl.mudar_membro(gid, cenario.pares[1], True, ator=ator_global(cenario.pares[0]), revisao_esperada=revisao())
    aid = acl.criar_atribuicao("LEITOR_CATALOGO", "GLOBAL", grupo_id=gid,
                               ator=ator_global(cenario.pares[0]), revisao_esperada=revisao())["AtribuicaoId"]
    acl.revogar_atribuicao(aid, ator=ator_global(cenario.pares[0]), revisao_esperada=revisao())
    acl.mudar_estado_grupo(gid, False, ator=ator_global(cenario.pares[0]), revisao_esperada=revisao())


def test_proprietario_pode_retirar_global_mas_nao_a_conta_local(cenario):
    acl.revogar_atribuicao(cenario.grants[1], ator=proprietario(cenario.conta), revisao_esperada=revisao())
    with cursor() as cur:
        local_grant = cur.execute("SELECT AtribuicaoId FROM web.AtribuicaoAcesso WHERE PessoaId=? AND Perfil='ADMINISTRADOR'",
                                 cenario.dono).fetchval()
    with pytest.raises(PermissionError, match="emergencia"):
        acl.revogar_atribuicao(local_grant, ator=proprietario(cenario.conta), revisao_esperada=revisao())
    with pytest.raises(PermissionError, match="emergencia"):
        acl.mudar_estado_pessoa(cenario.dono, False, ator=proprietario(cenario.conta), revisao_esperada=revisao())


@pytest.mark.parametrize("mudanca", ["revogada", "expirada", "versao", "oidc", "sem_referencia"])
def test_ator_obsoleto_ou_autenticacao_corporativa_nao_herda_propriedade(cenario, mudanca):
    ator = proprietario(cenario.conta)
    if mudanca == "oidc":
        ator = replace(ator, metodo_autenticacao="oidc")
    elif mudanca == "sem_referencia":
        ator = replace(ator, referencia_sessao_local=None)
    else:
        with conftest._connect(conftest.TEST_DB) as conn:
            cur = conn.cursor()
            if mudanca == "revogada":
                cur.execute("UPDATE authlocal.Sessao SET RevogadaEm=SYSUTCDATETIME() WHERE PessoaId=?", cenario.dono)
            elif mudanca == "versao":
                cur.execute("UPDATE authlocal.Conta SET Versao=Versao+1 WHERE Id=1")
            else:
                cur.execute("UPDATE authlocal.Sessao SET CriadaEm=DATEADD(HOUR,-2,SYSUTCDATETIME()),"
                            "ValidaAte=DATEADD(HOUR,-1,SYSUTCDATETIME()) WHERE PessoaId=?", cenario.dono)
    antes = revisao()
    with pytest.raises(h.ProprietarioNecessarioError):
        acl.revogar_atribuicao(cenario.grants[0], ator=ator, revisao_esperada=antes)
    assert revisao() == antes


def test_cas_preserva_decisao_do_proprietario(cenario):
    ator = proprietario(cenario.conta)
    antes = revisao()
    acl.criar_grupo("avanco-" + uuid4().hex, ator=ator, revisao_esperada=antes)
    with pytest.raises(acl.ConflitoPoliticaError):
        acl.revogar_atribuicao(cenario.grants[0], ator=ator, revisao_esperada=antes)


def test_http_projecoes_e_post_direto_concordam(cenario, monkeypatch):
    monkeypatch.setitem(app.dependency_overrides, obter_usuario_atual, lambda: ator_global(cenario.pares[0]))
    # Middleware OIDC e testado nos fluxos locais; aqui isolamos contrato das rotas com identidade autenticada.
    monkeypatch.setenv("GOVWEB_AUTH_MODE", "dev")
    config.get_settings.cache_clear()
    with TestClient(app) as client:
        refs = client.get(BASE + "/referencias").json()
        assert refs["administracao_global"] and not refs["proprietario_local"]
        admin = next(p for p in refs["perfis"] if p["codigo"] == "ADMINISTRADOR")
        assert not admin["pode_conceder"] and admin["motivo_bloqueio"]
        itens = client.get(BASE + "/atribuicoes?tamanho=100").json()["itens"]
        pares = [i for i in itens if i["id"] in cenario.grants]
        assert len(pares) == 2 and all(not p["pode_revogar"] and p["motivo_bloqueio_revogacao"] for p in pares)
        pessoas = client.get(BASE + "/pessoas?tamanho=100").json()["itens"]
        assert all(not p["pode_alterar_estado"] and p["motivo_bloqueio_estado"] for p in pessoas)
        resposta = client.post(BASE + "/atribuicoes/" + str(cenario.grants[0]) + "/revogar",
                               json={"revisao_esperada": revisao()})
        assert resposta.status_code == 403
        assert resposta.json()["codigo"] == "PROPRIETARIO_NECESSARIO"
    config.get_settings.cache_clear()


def test_sessao_corporativa_global_com_claim_owner_nao_pode_ativar_provedor(local, monkeypatch):
    from test_local_sso import preparar, prova

    conta, headers, client, issuer, rev, sessao = preparar(local, monkeypatch)
    comprovacao = prova(conta, issuer, rev, sessao)
    ativar = {"revisao_id": rev["revisao_id"], "versao_esperada": rev["versao"],
              "revisao_acl": comprovacao["revisao_acl"], "teste_id": comprovacao["prova_id"],
              "conceder_admin_testado": True}
    assert client.get("/api/admin/sso", headers=headers).json()["pode_ativar"]
    resposta = client.post("/api/admin/sso/ativar", headers=headers, json=ativar)
    assert resposta.status_code == 200, resposta.text
    chave = config.get_settings().sso_key.get_secret_value()
    binding = oidc.gerar_token()
    inicio = oidc.criar_transacao(rev["revisao_id"], binding, chave=chave, finalidade="LOGIN")
    contexto = oidc.consumir_transacao(inicio.state, binding, finalidade="LOGIN", chave=chave)
    corporativa = oidc.emitir_sessao(
        contexto, issuer=issuer, subject="admin-comprovado", claims={"roles": ["owner", "admin"]},
        expira_prova_oidc=datetime.now(UTC) + timedelta(minutes=20), chave=chave,
    )
    corporativo = headers | {"X-Farol-Session": corporativa.token,
                            "X-Farol-CSRF": corporativa.csrf}
    estado_antes = oidc.ler_configuracao()
    estado = client.get("/api/admin/sso", headers=corporativo)
    assert estado.status_code == 200, estado.text
    assert not estado.json()["pode_ativar"] and estado.json()["motivo_bloqueio_ativacao"]
    resposta = client.post("/api/admin/sso/ativar", headers=corporativo, json=ativar)
    assert resposta.status_code == 403, resposta.text
    assert resposta.json()["codigo"] == "PROPRIETARIO_NECESSARIO"
    assert oidc.ler_configuracao() == estado_antes
    refs = client.get(BASE + "/referencias", headers=corporativo).json()
    assert refs["administracao_global"] and not refs["proprietario_local"]
    sessao_publica = client.get("/internal/oidc/sessao", headers=headers)
    assert sessao_publica.status_code == 401
    assert conta.session_token not in sessao_publica.text


def test_projecoes_grupo_e_vinculo_protegidos_preservam_visibilidade(cenario, monkeypatch):
    gid = acl.criar_grupo("projecao-" + uuid4().hex, ator=proprietario(cenario.conta),
                          revisao_esperada=revisao())["GrupoId"]
    acl.criar_atribuicao("ADMINISTRADOR", "GLOBAL", grupo_id=gid,
                         ator=proprietario(cenario.conta), revisao_esperada=revisao())
    acl.mudar_membro(gid, cenario.pares[1], True, ator=proprietario(cenario.conta), revisao_esperada=revisao())
    vid = acl.vincular_grupo_oidc(gid, "https://idp.exemplo.invalid", "roles", "owner",
                                  ator=proprietario(cenario.conta), revisao_esperada=revisao())["VinculoId"]
    acl.mudar_estado_grupo(gid, False, ator=proprietario(cenario.conta), revisao_esperada=revisao())
    monkeypatch.setitem(app.dependency_overrides, obter_usuario_atual, lambda: ator_global(cenario.pares[0]))
    monkeypatch.setenv("GOVWEB_AUTH_MODE", "dev")
    config.get_settings.cache_clear()
    with TestClient(app) as client:
        grupos = client.get(BASE + "/grupos?tamanho=100").json()["itens"]
        grupo = next(g for g in grupos if g["id"] == gid)
        assert grupo["administracao_global_protegida"] and not grupo["ativo"]
        assert not grupo["pode_alterar_estado"] and not grupo["pode_gerir_membros"]
        assert not grupo["pode_gerir_vinculos"] and grupo["motivo_bloqueio"]
        membros = client.get(BASE + "/grupos/" + str(gid) + "/membros").json()
        assert not membros["pode_gerir_membros"]
        assert not membros["itens"][0]["pode_alterar_estado"]
        vinculos = client.get(BASE + "/vinculos-oidc?tamanho=100").json()["itens"]
        vinculo = next(v for v in vinculos if v["id"] == vid)
        assert not vinculo["pode_revogar"] and vinculo["motivo_bloqueio_revogacao"]
    config.get_settings.cache_clear()
