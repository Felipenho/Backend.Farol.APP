"""Regressoes de concessao inicial: metodo comprovado e rollback depois do INSERT."""
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from uuid import uuid4

from test_local_repositorio import local as local
from test_local_sso import preparar, prova

from govweb import config
from govweb import oidc_repositorio as oidc
from govweb.acesso_repositorio import UltimoAdministradorError
from govweb.db import cursor


def fotografia():
    with cursor() as cur:
        return {
            "configuracao": tuple(cur.execute(
                "SELECT Versao,RevisaoAtivaId,RevisaoCandidataId,GeracaoAtiva "
                "FROM sso.Configuracao WHERE ConfiguracaoId=1"
            ).fetchone()),
            "acl": cur.execute("SELECT Revisao FROM web.PoliticaAcesso WHERE PoliticaId=1").fetchval(),
            "pessoas": cur.execute("SELECT COUNT(*) FROM web.Pessoa").fetchval(),
            "grants": cur.execute("SELECT COUNT(*) FROM web.AtribuicaoAcesso").fetchval(),
            "auditoria": cur.execute("SELECT COUNT(*) FROM web.AuditoriaAcao").fetchval(),
        }


def corpo_ativacao(revisao, comprovacao):
    return {
        "revisao_id": revisao["revisao_id"],
        "versao_esperada": revisao["versao"],
        "revisao_acl": comprovacao["revisao_acl"],
        "teste_id": comprovacao["prova_id"],
        "conceder_admin_testado": True,
    }


def test_sessao_oidc_global_nao_concede_admin_pelo_fluxo_local(local, monkeypatch):
    conta, headers, client, issuer, revisao, sessao = preparar(local, monkeypatch)
    comprovacao = prova(conta, issuer, revisao, sessao)
    ativacao = client.post(
        "/api/admin/sso/ativar", headers=headers,
        json=corpo_ativacao(revisao, comprovacao),
    )
    assert ativacao.status_code == 200, ativacao.text

    # Sessao corporativa real emitida pelo repositorio apos consumir uma
    # transacao LOGIN. Nao forjar metodo no corpo nem nos headers do cliente.
    chave = config.get_settings().sso_key.get_secret_value()
    vinculo = oidc.gerar_token()
    inicio = oidc.criar_transacao(revisao["revisao_id"], vinculo, chave=chave)
    contexto = oidc.consumir_transacao(inicio.state, vinculo, finalidade="LOGIN", chave=chave)
    corporativa = oidc.emitir_sessao(
        contexto, issuer=issuer, subject="admin-comprovado", claims={"roles": ["admin"]},
        expira_prova_oidc=datetime.now(UTC) + timedelta(minutes=20), chave=chave,
    )
    headers_oidc = headers | {
        "X-Farol-Session": corporativa.token, "X-Farol-CSRF": corporativa.csrf,
    }
    atual = client.get("/internal/oidc/sessao", headers=headers_oidc)
    assert atual.status_code == 200, atual.text
    sessao_oidc = atual.json()
    assert sessao_oidc["autenticacao"] == "oidc"
    assert "admin.sso" in sessao_oidc["capacidades"]

    outro_issuer = "https://idp.exemplo.invalid/" + uuid4().hex
    candidata = client.post("/api/admin/sso/revisoes", headers=headers_oidc, json={
        "versao_esperada": oidc.ler_configuracao()["versao"],
        "nome": "Novo provedor sintetico", "issuer": outro_issuer,
        "client_id": "farol", "segredo": "outro-segredo-sintetico",
    })
    assert candidata.status_code == 201, candidata.text
    nova = candidata.json()
    outra_prova = prova(
        SimpleNamespace(session_token=corporativa.token), outro_issuer, nova,
        sessao_oidc, subject="destinatario-sem-grant",
    )
    antes = fotografia()
    resposta = client.post(
        "/api/admin/sso/ativar", headers=headers_oidc,
        json=corpo_ativacao(nova, outra_prova),
    )
    assert resposta.status_code == 403, resposta.text
    assert "local" in resposta.json()["detail"].lower()
    assert fotografia() == antes
    with cursor() as cur:
        assert cur.execute(
            "SELECT COUNT(*) FROM web.IdentidadeExterna WHERE Issuer=?", outro_issuer,
        ).fetchval() == 0
        assert cur.execute(
            "SELECT UtilizadaEm FROM sso.ProvaTeste WHERE ProvaId=?", outra_prova["prova_id"],
        ).fetchval() is None


def test_falha_apos_insert_desfaz_pessoa_grant_acl_e_auditoria(local, monkeypatch):
    conta, headers, client, issuer, revisao, sessao = preparar(local, monkeypatch)
    comprovacao = prova(conta, issuer, revisao, sessao, subject="candidato-rollback")
    antes = fotografia()
    observada = {}

    def falhar_depois_da_concessao(cur, *, issuer):
        # O teste verifica o ponto da falha: o INSERT e sua auditoria ja foram
        # executados dentro da transacao, antes da garantia final do provedor.
        pessoa = cur.execute(
            "SELECT PessoaId FROM web.IdentidadeExterna WHERE Issuer=? AND Subject='candidato-rollback'",
            issuer,
        ).fetchval()
        assert pessoa is not None
        assert cur.execute(
            "SELECT COUNT(*) FROM web.AtribuicaoAcesso WHERE PessoaId=? "
            "AND Perfil='ADMINISTRADOR' AND TipoEscopo='GLOBAL' "
            "AND RevogadaEm IS NULL AND ValidaAte IS NULL", pessoa,
        ).fetchval() == 1
        assert cur.execute(
            "SELECT COUNT(*) FROM web.AuditoriaAcao WHERE Acao='SSO_CONCEDER_ADMIN_TESTADO' "
            "AND EntidadeId=?", str(pessoa),
        ).fetchval() == 1
        observada["pessoa"] = pessoa
        raise UltimoAdministradorError("Falha sintetica depois da concessao")

    monkeypatch.setattr(oidc, "exigir_administrador_permanente_no_cursor", falhar_depois_da_concessao)
    resposta = client.post(
        "/api/admin/sso/ativar", headers=headers,
        json=corpo_ativacao(revisao, comprovacao),
    )
    assert resposta.status_code == 409, resposta.text
    assert "pessoa" in observada
    assert fotografia() == antes
    with cursor() as cur:
        assert cur.execute(
            "SELECT COUNT(*) FROM web.Pessoa WHERE PessoaId=?", observada["pessoa"],
        ).fetchval() == 0
        assert cur.execute(
            "SELECT COUNT(*) FROM web.AtribuicaoAcesso WHERE PessoaId=?", observada["pessoa"],
        ).fetchval() == 0
        assert cur.execute(
            "SELECT COUNT(*) FROM web.IdentidadeExterna WHERE Issuer=?", issuer,
        ).fetchval() == 0
        assert cur.execute(
            "SELECT UtilizadaEm FROM sso.ProvaTeste WHERE ProvaId=?", comprovacao["prova_id"],
        ).fetchval() is None
