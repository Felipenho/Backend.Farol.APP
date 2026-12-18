"""Identidade exata e sem grants implicitos em metastore descartavel."""
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

import pytest

from govweb import identidade_repositorio as repo
from govweb.db import cursor


def test_identidade_exata_nao_usa_rotulo_email_ou_colacao():
    issuer = "https://login.exemplo.invalid/" + uuid4().hex
    pessoa = repo.registrar_identidade_verificada(issuer, "pessoa", "mesmo@exemplo.invalid")
    assert repo.registrar_identidade_verificada(issuer, "pessoa", "Novo nome") == pessoa
    diferentes = {
        repo.registrar_identidade_verificada(issuer, "Pessoa", "mesmo@exemplo.invalid"),
        repo.registrar_identidade_verificada(issuer, "pessoa ", "mesmo@exemplo.invalid"),
        repo.registrar_identidade_verificada(issuer + "/", "pessoa", "mesmo@exemplo.invalid"),
        repo.registrar_identidade_verificada(issuer.upper(), "pessoa", "mesmo@exemplo.invalid"),
    }
    assert len(diferentes) == 4 and pessoa not in diferentes
    with cursor() as cur:
        assert cur.execute(
            "SELECT COUNT(*) FROM web.AtribuicaoAcesso WHERE PessoaId=?", pessoa,
        ).fetchval() == 0
        assert cur.execute("SELECT Rotulo FROM web.Pessoa WHERE PessoaId=?", pessoa).fetchval() == "Novo nome"
        row = cur.execute(
            "SELECT IssuerHash,SubjectHash FROM web.IdentidadeExterna WHERE PessoaId=?", pessoa,
        ).fetchone()
        assert bytes(row.IssuerHash) == repo.hash_exato(issuer)
        assert bytes(row.SubjectHash) == repo.hash_exato("pessoa")


def test_jit_concorrente_cria_uma_identidade_e_audita_uma_vez():
    issuer = "https://login.exemplo.invalid/" + uuid4().hex
    with ThreadPoolExecutor(max_workers=4) as pool:
        pessoas = list(pool.map(lambda _: repo.registrar_identidade_verificada(issuer, "concorrente"), range(4)))
    assert len(set(pessoas)) == 1
    with cursor() as cur:
        assert cur.execute(
            "SELECT COUNT(*) FROM web.IdentidadeExterna WHERE PessoaId=?", pessoas[0],
        ).fetchval() == 1
        assert cur.execute(
            "SELECT COUNT(*) FROM web.AuditoriaAcao WHERE SujeitoId=? AND Acao='REGISTRAR_IDENTIDADE'",
            "farol:" + pessoas[0],
        ).fetchval() == 1


def test_colisao_de_hash_falha_sem_reassociar(monkeypatch):
    issuer = "https://login.exemplo.invalid/" + uuid4().hex
    pessoa = repo.registrar_identidade_verificada(issuer, "original", "Nome original")
    hash_real = repo.hash_exato
    monkeypatch.setattr(repo, "hash_exato",
                        lambda valor: hash_real("original" if valor == "colisao" else valor))
    with pytest.raises(repo.ColisaoIdentidadeError):
        repo.registrar_identidade_verificada(issuer, "colisao", "Nome intruso")
    with cursor() as cur:
        assert cur.execute("SELECT Rotulo FROM web.Pessoa WHERE PessoaId=?", pessoa).fetchval() == "Nome original"


@pytest.mark.parametrize(("issuer", "subject"), [
    ("", "x"), ("x", ""), ("x", "a" * 256), ("a" * 2049, "x"), ("x", "\x00"), ("x", "😀" * 128),
])
def test_rejeita_texto_invalido_sem_truncar(issuer, subject):
    with pytest.raises(ValueError):
        repo.registrar_identidade_verificada(issuer, subject)
