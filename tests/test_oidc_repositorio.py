"""Contratos de armazenamento OIDC, com SQL Server reservado e credenciais efemeras."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from uuid import uuid4

import conftest
import pyodbc
import pytest
from cryptography.fernet import Fernet

from govweb import oidc_repositorio as repo
from govweb.db import cursor
from govweb.identidade import Usuario
from govweb.identidade_repositorio import registrar_identidade_verificada

AUTOR = Usuario("sso-admin@teste", "ADMIN", "dev:sso-admin-teste")


pytestmark = pytest.mark.usefixtures("admissao_oidc_isolada")


@pytest.fixture(scope="module", autouse=True)
def preparar_armazenamento_oidc(banco_da_suite):
    # Reaplicar o DDL prova idempotencia, usando os grants reais do deploy.
    # Todas as operacoes permanecem no banco reservado da suite.
    with conftest._connect(conftest.TEST_DB) as conn:
        cur = conn.cursor()
        for _ in range(2):
            for lote in conftest._batches(conftest._script_teste("26-login-oidc.sql")):
                cur.execute(lote)
        for lote in conftest._batches(conftest._script_teste("32-seguranca-webui.sql")):
            cur.execute(lote)


@pytest.fixture
def chave():
    return Fernet.generate_key()


def _politica():
    with cursor() as cur:
        return cur.execute("SELECT Revisao FROM web.PoliticaAcesso WHERE PoliticaId=1").fetchval()


def _rascunho(chave, issuer=None):
    config = repo.ConfiguracaoOidc("Provedor de teste", issuer or "https://idp.exemplo.invalid/" + uuid4().hex,
                                 "farol-cliente")
    revisao = repo.criar_revisao(config, "segredo-unico-do-teste", chave=chave,
                                versao_esperada=repo.ler_configuracao()["versao"], autor=AUTOR)
    return config, revisao


def _teste(config, revisao, chave, subject="admin"):
    vinculo, iniciador = repo.gerar_token(), repo.gerar_token()
    inicio = repo.criar_transacao(revisao["revisao_id"], vinculo, chave=chave, finalidade="TESTE",
                                 iniciador_sujeito_id=AUTOR.sujeito_id, vinculo_iniciador=iniciador)
    contexto = repo.consumir_transacao(inicio.state, vinculo, finalidade="TESTE", chave=chave)
    prova = repo.registrar_prova_teste(contexto, issuer=config.issuer, subject=subject,
        claims={"groups": ["administradores"]}, expira_prova_oidc=datetime.now(UTC) + timedelta(hours=1),
        revisao_acl=_politica(), chave=chave)
    return prova, iniciador, contexto


def _administrador_permanente(issuer):
    pessoa = registrar_identidade_verificada(issuer, "admin", "Administrador de teste")
    with conftest._connect(conftest.TEST_DB) as conn:
        cur = conn.cursor()
        existente = cur.execute(
            "SELECT AtribuicaoId FROM web.AtribuicaoAcesso WHERE PessoaId=? "
            "AND GrupoId IS NULL AND Perfil='ADMINISTRADOR' AND TipoEscopo='GLOBAL' "
            "AND RevogadaEm IS NULL AND ValidaAte IS NULL", pessoa,
        ).fetchval()
        if existente is None:
            cur.execute(
                "INSERT INTO web.AtribuicaoAcesso(PessoaId,Perfil,TipoEscopo,ValidaAte) "
                "VALUES(?,'ADMINISTRADOR','GLOBAL',NULL)", pessoa,
            )
            cur.execute("UPDATE web.PoliticaAcesso SET Revisao=Revisao+1 WHERE PoliticaId=1")
    return pessoa


def _ativar(config, revisao, chave):
    pessoa = _administrador_permanente(config.issuer)
    prova, iniciador, _ = _teste(config, revisao, chave)

    def validar(cur, autor, candidato):
        assert autor.sujeito_id == AUTOR.sujeito_id
        assert candidato["pessoa_id"] == pessoa
        assert candidato["claims"]["groups"] == ["administradores"]
        assert cur.execute("SELECT Revisao FROM web.PoliticaAcesso WHERE PoliticaId=1").fetchval() == _politica()

    resultado = repo.ativar_revisao(revisao["revisao_id"], versao_esperada=repo.ler_configuracao()["versao"],
        revisao_acl=_politica(), prova_id=prova["prova_id"], autor=AUTOR, vinculo_iniciador=iniciador,
        chave=chave, validar_administradores=validar)
    return pessoa, resultado


def _login(config, revisao, chave):
    vinculo = repo.gerar_token()
    inicio = repo.criar_transacao(revisao["revisao_id"], vinculo, chave=chave)
    contexto = repo.consumir_transacao(inicio.state, vinculo, finalidade="LOGIN", chave=chave)
    return contexto


def _emitir(config, contexto, chave, **kwargs):
    return repo.emitir_sessao(contexto, issuer=config.issuer, subject="admin", claims={"roles": ["leitura"]},
        expira_prova_oidc=kwargs.get("expira", datetime.now(UTC) + timedelta(hours=1)), chave=chave)


def test_revisao_imutavel_cifra_e_leitura_sem_segredo(chave):
    config, revisao = _rascunho(chave)
    material = repo.obter_material_login(revisao["revisao_id"], chave=chave)
    assert material.configuracao == config
    assert material.segredo == "segredo-unico-do-teste"
    assert material.segredo not in repr(material)
    assert material.segredo not in str(repo.ler_configuracao())
    with pytest.raises(repo.MaterialOidcInvalido):
        repo.obter_material_login(revisao["revisao_id"], chave=Fernet.generate_key())
    with pytest.raises(ValueError):
        repo.obter_material_login(revisao["revisao_id"], chave=b"")
    with conftest._connect(conftest.TEST_DB) as conn:
        with pytest.raises(pyodbc.Error, match="51026"):
            conn.cursor().execute("UPDATE sso.Revisao SET CriadaPor='outro' WHERE RevisaoId=?", revisao["revisao_id"])
        with pytest.raises(pyodbc.Error, match="51026"):
            conn.cursor().execute("DELETE FROM sso.Revisao WHERE RevisaoId=?", revisao["revisao_id"])


def test_edicoes_concorrentes_cas_so_uma_confirma(chave):
    versao = repo.ler_configuracao()["versao"]
    config = repo.ConfiguracaoOidc("Concorrencia", "https://idp.exemplo.invalid/" + uuid4().hex, "cliente")

    def editar(_):
        try:
            return repo.criar_revisao(config, "segredo", chave=chave, versao_esperada=versao, autor=AUTOR)
        except repo.VersaoOidcDivergente:
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        resultados = list(pool.map(editar, range(2)))
    assert sum(r is not None for r in resultados) == 1
    assert repo.ler_configuracao()["versao"] == versao + 1


def test_falha_da_auditoria_desfaz_revisao_e_ponteiro(chave, monkeypatch):
    antes = repo.ler_configuracao()

    def falhar(*args, **kwargs):
        raise RuntimeError("auditoria indisponivel")

    monkeypatch.setattr(repo.auditoria, "registrar", falhar)
    with pytest.raises(RuntimeError, match="auditoria indisponivel"):
        _rascunho(chave)
    assert repo.ler_configuracao() == antes


def test_state_exige_vinculo_finalidade_e_so_consume_uma_vez(chave):
    _, revisao = _rascunho(chave)
    vinculo, iniciador = repo.gerar_token(), repo.gerar_token()
    inicio = repo.criar_transacao(revisao["revisao_id"], vinculo, chave=chave, finalidade="TESTE",
                                 iniciador_sujeito_id=AUTOR.sujeito_id, vinculo_iniciador=iniciador)
    with pytest.raises(repo.FluxoOidcInvalido):
        repo.consumir_transacao(inicio.state, repo.gerar_token(), finalidade="TESTE", chave=chave)
    with pytest.raises(repo.FluxoOidcInvalido):
        repo.consumir_transacao(inicio.state, vinculo, finalidade="LOGIN", chave=chave)

    def consumir(_):
        try:
            return repo.consumir_transacao(inicio.state, vinculo, finalidade="TESTE", chave=chave)
        except repo.FluxoOidcInvalido:
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        resultados = list(pool.map(consumir, range(2)))
    assert sum(r is not None for r in resultados) == 1
    contexto = next(r for r in resultados if r is not None)
    assert contexto.nonce == inicio.nonce and contexto.code_verifier == inicio.code_verifier
    assert contexto.comprovante not in repr(contexto) and inicio.state not in repr(inicio)
    with cursor() as cur:
        assert cur.execute("SELECT ConsumidaEm FROM sso.Transacao WHERE TransacaoId=?", inicio.transacao_id).fetchval()


def test_teste_nao_faz_jit_nao_emite_sessao_e_conclusao_e_unica(chave):
    config, revisao = _rascunho(chave)
    prova, _, contexto = _teste(config, revisao, chave, subject="desconhecido")
    assert prova["pessoa_id"] is None
    with cursor() as cur:
        assert cur.execute("SELECT COUNT(*) FROM web.IdentidadeExterna WHERE IssuerHash=?",
                           repo.hash_exato(config.issuer)).fetchval() == 0
        assert cur.execute("SELECT COUNT(*) FROM sso.Sessao WHERE TransacaoId=?", contexto.transacao_id).fetchval() == 0
    with pytest.raises(repo.FluxoOidcInvalido):
        _emitir(config, contexto, chave)
    with pytest.raises(repo.FluxoOidcInvalido):
        repo.registrar_prova_teste(contexto, issuer=config.issuer, subject="desconhecido", claims={},
            expira_prova_oidc=datetime.now(UTC) + timedelta(hours=1), revisao_acl=_politica(), chave=chave)


def test_ativacao_exige_iniciador_politica_e_autorizador_no_lock(chave):
    config, revisao = _rascunho(chave)
    _administrador_permanente(config.issuer)
    prova, iniciador, _ = _teste(config, revisao, chave)
    argumentos = dict(versao_esperada=revisao["versao"], revisao_acl=_politica(), prova_id=prova["prova_id"],
                     autor=AUTOR, vinculo_iniciador=iniciador, chave=chave)
    estado = repo.ler_configuracao()

    def recusar(cur, autor, candidato):
        assert candidato["issuer"] == config.issuer
        raise PermissionError("sem administracao local")

    with pytest.raises(PermissionError, match="administracao local"):
        repo.ativar_revisao(revisao["revisao_id"], **argumentos, validar_administradores=recusar)
    with pytest.raises(repo.FluxoOidcInvalido):
        repo.ativar_revisao(revisao["revisao_id"], **{**argumentos, "vinculo_iniciador": repo.gerar_token()},
                           validar_administradores=recusar)
    with pytest.raises(repo.VersaoOidcDivergente):
        repo.ativar_revisao(revisao["revisao_id"], **{**argumentos, "revisao_acl": _politica() + 1},
                           validar_administradores=recusar)
    assert repo.ler_configuracao() == estado
    with cursor() as cur:
        assert cur.execute("SELECT UtilizadaEm FROM sso.ProvaTeste WHERE ProvaId=?", prova["prova_id"]).fetchval() is None


def test_sessao_tem_limite_csrf_revogacao_e_conclusao_unica(chave):
    config, revisao = _rascunho(chave)
    pessoa, _ = _ativar(config, revisao, chave)
    contexto = _login(config, revisao, chave)
    expira = datetime.now(UTC).replace(microsecond=0) + timedelta(minutes=5)
    sessao = _emitir(config, contexto, chave, expira=expira)
    assert sessao.valida_ate <= expira
    leitura = repo.obter_sessao(sessao.token, chave=chave, csrf=sessao.csrf)
    assert leitura["pessoa_id"] == pessoa and leitura["claims"] == {"roles": ["leitura"]}
    assert sessao.token not in str(leitura) and sessao.csrf not in str(leitura)
    assert repo.obter_sessao(sessao.token, chave=chave, csrf=repo.gerar_token()) is None
    with pytest.raises(repo.FluxoOidcInvalido):
        _emitir(config, contexto, chave)
    repo.revogar_sessao(sessao.token)
    repo.revogar_sessao(sessao.token)
    assert repo.obter_sessao(sessao.token, chave=chave) is None


def test_conclusao_fabricada_nao_emite_sessao_e_issuer_deve_ser_exato(chave):
    config, revisao = _rascunho(chave)
    _ativar(config, revisao, chave)
    contexto = _login(config, revisao, chave)
    with pytest.raises(repo.FluxoOidcInvalido):
        _emitir(config, replace(contexto, comprovante=repo.gerar_token()), chave)
    with pytest.raises(repo.FluxoOidcInvalido):
        repo.emitir_sessao(contexto, issuer=config.issuer.upper(), subject="admin", claims={},
                          expira_prova_oidc=datetime.now(UTC) + timedelta(hours=1), chave=chave)
    sessao = _emitir(config, contexto, chave)
    assert repo.obter_sessao(sessao.token, chave=chave) is not None


def test_reativacao_da_mesma_revisao_nao_ressuscita_sessoes_ou_callbacks(chave):
    config, revisao = _rascunho(chave)
    _ativar(config, revisao, chave)
    sessao = _emitir(config, _login(config, revisao, chave), chave)
    retorno_pendente = _login(config, revisao, chave)
    _ativar(config, revisao, chave)
    assert repo.obter_sessao(sessao.token, chave=chave) is None
    with pytest.raises(repo.FluxoOidcInvalido):
        _emitir(config, retorno_pendente, chave)


def test_rascunho_novo_invalida_teste_mas_preserva_sessao_ativa(chave):
    config, revisao = _rascunho(chave)
    _ativar(config, revisao, chave)
    sessao = _emitir(config, _login(config, revisao, chave), chave)
    prova, iniciador, _ = _teste(config, revisao, chave)
    _rascunho(chave)
    assert repo.obter_sessao(sessao.token, chave=chave) is not None
    with pytest.raises(repo.VersaoOidcDivergente):
        repo.ativar_revisao(revisao["revisao_id"], versao_esperada=repo.ler_configuracao()["versao"],
            revisao_acl=_politica(), prova_id=prova["prova_id"], autor=AUTOR, vinculo_iniciador=iniciador,
            chave=chave, validar_administradores=lambda *_: None)


@pytest.mark.parametrize("issuer", ["http://idp.invalid", "https://user@idp.invalid", "https://idp.invalid/#x",
                                  "https://idp.invalid/?x=y", "https://idp.invalid/\n", "https://idp.invalid:0"])
def test_configuracao_recusa_enderecos_incompativeis(issuer):
    with pytest.raises(ValueError):
        repo.ConfiguracaoOidc("IdP", issuer, "cliente")


@pytest.mark.parametrize("claims", [{"groups": "admin"}, {"roles": [123]}, {"groups": ["x" * 513]}])
def test_claims_malformados_nao_viram_concessoes(chave, claims):
    config, revisao = _rascunho(chave)
    _ativar(config, revisao, chave)
    contexto = _login(config, revisao, chave)
    with pytest.raises(ValueError):
        repo.emitir_sessao(contexto, issuer=config.issuer, subject="admin", claims=claims,
                          expira_prova_oidc=datetime.now(UTC) + timedelta(hours=1), chave=chave)

def test_prazos_sao_verificados_no_consumo_na_prova_e_na_sessao(chave):
    config, revisao = _rascunho(chave)
    _ativar(config, revisao, chave)
    vinculo = repo.gerar_token()
    inicio = repo.criar_transacao(revisao["revisao_id"], vinculo, chave=chave)
    with conftest._connect(conftest.TEST_DB) as conn:
        conn.cursor().execute(
            "UPDATE sso.Transacao SET CriadaEm=DATEADD(hour,-2,SYSUTCDATETIME()),"
            "ValidaAte=DATEADD(hour,-1,SYSUTCDATETIME()) WHERE TransacaoId=?", inicio.transacao_id,
        )
    with pytest.raises(repo.FluxoOidcInvalido):
        repo.consumir_transacao(inicio.state, vinculo, finalidade="LOGIN", chave=chave)
    contexto = _login(config, revisao, chave)
    with pytest.raises(repo.FluxoOidcInvalido):
        _emitir(config, contexto, chave, expira=datetime.now(UTC) - timedelta(seconds=1))
    sessao = _emitir(config, contexto, chave)
    with conftest._connect(conftest.TEST_DB) as conn:
        conn.cursor().execute(
            "UPDATE sso.Sessao SET CriadaEm=DATEADD(hour,-2,SYSUTCDATETIME()),"
            "ValidaAte=DATEADD(hour,-1,SYSUTCDATETIME()) WHERE SessaoHash=?", repo._hash_token(sessao.token),
        )
    assert repo.obter_sessao(sessao.token, chave=chave) is None
    prova, iniciador, _ = _teste(config, revisao, chave)
    with conftest._connect(conftest.TEST_DB) as conn:
        conn.cursor().execute(
            "UPDATE sso.ProvaTeste SET CriadaEm=DATEADD(hour,-2,SYSUTCDATETIME()),"
            "ValidaAte=DATEADD(hour,-1,SYSUTCDATETIME()) WHERE ProvaId=?", prova["prova_id"],
        )
    with pytest.raises(repo.FluxoOidcInvalido):
        repo.ativar_revisao(revisao["revisao_id"], versao_esperada=repo.ler_configuracao()["versao"],
            revisao_acl=_politica(), prova_id=prova["prova_id"], autor=AUTOR, vinculo_iniciador=iniciador,
            chave=chave, validar_administradores=lambda *_: None)


def test_duas_conclusoes_concorrentes_emitem_so_uma_sessao(chave):
    config, revisao = _rascunho(chave)
    pessoa, _ = _ativar(config, revisao, chave)
    contexto = _login(config, revisao, chave)

    def concluir(_):
        try:
            return _emitir(config, contexto, chave)
        except repo.FluxoOidcInvalido:
            return None

    with ThreadPoolExecutor(max_workers=2) as pool:
        sessoes = list(pool.map(concluir, range(2)))
    assert sum(s is not None for s in sessoes) == 1
    sessao = next(s for s in sessoes if s is not None)
    with conftest._connect(conftest.TEST_DB) as conn:
        conn.cursor().execute("UPDATE web.Pessoa SET Ativa=0 WHERE PessoaId=?", pessoa)
    assert repo.obter_sessao(sessao.token, chave=chave) is None


@pytest.mark.parametrize("claims,esperado", [
    ({"groups": ["admin"], "roles": ["leitor"], "hasgroups": True}, {"roles": ["leitor"]}),
    ({"groups": ["admin"], "roles": ["leitor"], "_claim_names": {"groups": "remoto"}}, {"roles": ["leitor"]}),
    ({"groups": ["admin"], "roles": ["admin"], "_claim_names": {"roles": "remoto"}}, {"groups": ["admin"]}),
    ({"groups": ["admin"], "roles": ["admin"], "_claim_names": "invalido"}, {}),
])
def test_claims_distribuidos_nao_recuperam_direitos_na_persistencia(chave, claims, esperado):
    config, revisao = _rascunho(chave)
    _ativar(config, revisao, chave)
    contexto = _login(config, revisao, chave)
    sessao = repo.emitir_sessao(contexto, issuer=config.issuer, subject="admin", claims=claims,
        expira_prova_oidc=datetime.now(UTC) + timedelta(hours=1), chave=chave)
    assert repo.obter_sessao(sessao.token, chave=chave)["claims"] == esperado

    vinculo, iniciador = repo.gerar_token(), repo.gerar_token()
    inicio = repo.criar_transacao(revisao["revisao_id"], vinculo, chave=chave, finalidade="TESTE",
                                 iniciador_sujeito_id=AUTOR.sujeito_id, vinculo_iniciador=iniciador)
    contexto_teste = repo.consumir_transacao(inicio.state, vinculo, finalidade="TESTE", chave=chave)
    prova = repo.registrar_prova_teste(contexto_teste, issuer=config.issuer, subject="admin", claims=claims,
        expira_prova_oidc=datetime.now(UTC) + timedelta(hours=1), revisao_acl=_politica(), chave=chave)

    def conferir(cur, autor, candidato):
        assert candidato["claims"] == esperado

    repo.ativar_revisao(revisao["revisao_id"], versao_esperada=repo.ler_configuracao()["versao"],
        revisao_acl=_politica(), prova_id=prova["prova_id"], autor=AUTOR, vinculo_iniciador=iniciador,
        chave=chave, validar_administradores=conferir)
