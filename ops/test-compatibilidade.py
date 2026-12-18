"""Testes do contrato entre imagens. Não dependem de outros repositórios nem do Docker."""
from __future__ import annotations

import io
import unittest
from contextlib import redirect_stderr
from unittest.mock import patch

import compatibilidade as compat


def rotulos(nome: str) -> dict:
    banco = "1/versao-qa/" + "f" * 64
    contratos = {
        "frontend": {"api": "1"},
        "backend": {"apis": "1,2", "fila": "3", "autorizacao": "1", "banco": banco},
        "worker": {"fila": "3", "autorizacao": "1", "banco": banco},
    }
    return {
        "io.farol.componente": nome,
        "org.opencontainers.image.version": "1.0.0",
        "org.opencontainers.image.revision": {"frontend": "a"*64, "backend": "b"*40, "worker": "c"*64}[nome],
        **{"io.farol." + chave: valor for chave, valor in contratos[nome].items()},
    }


def componentes() -> dict:
    return {nome: compat.metadados(nome, rotulos(nome)) for nome in compat.SERVICOS}


class Compatibilidade(unittest.TestCase):
    def test_atualizacao_e_retorno_aceitam_versoes_e_revisoes_diferentes(self):
        dados = componentes()
        dados["frontend"].update(versao="2.1.0", api="2")
        dados["backend"].update(versao="1.8.2", apis="1,2")
        dados["worker"].update(versao="0.9.1")
        compat.validar_combinacao(dados)
        dados["frontend"].update(versao="1.7.5", api="1")
        compat.validar_combinacao(dados)

    def test_retorno_incompativel_nao_e_liberado_por_igualdade_de_versao(self):
        dados = componentes()
        dados["backend"]["apis"] = "10,11"
        dados["frontend"]["api"] = "1"
        with self.assertRaisesRegex(ValueError, "Frontend exige API"):
            compat.validar_combinacao(dados)

    def test_contrato_de_fila_autorizacao_e_banco_sao_independentes(self):
        for campo in ("fila", "autorizacao", "banco"):
            with self.subTest(campo=campo), self.assertRaisesRegex(ValueError, "incompatível"):
                dados = componentes()
                dados["worker"][campo] = "9" + dados["worker"][campo]
                compat.validar_combinacao(dados)

    def test_metadados_ausentes_imagem_trocada_ou_identidade_invalida_bloqueiam(self):
        for nome in compat.SERVICOS:
            labels = rotulos(nome)
            for chave in labels:
                with self.subTest(componente=nome, ausente=chave):
                    incompleto = labels.copy()
                    del incompleto[chave]
                    with self.assertRaises(ValueError):
                        compat.metadados(nome, incompleto)
        for chave, valor in (("org.opencontainers.image.version", "latest"),
                             ("org.opencontainers.image.revision", "local-unversioned"),
                             ("io.farol.componente", "worker"), ("io.farol.apis", "1,*"),
                             ("io.farol.banco", "farol-v1")):
            with self.subTest(rotulo=chave), self.assertRaises(ValueError):
                compat.metadados("backend", {**rotulos("backend"), chave: valor})

    def test_cli_bloqueia_revisao_inesperada(self):
        dados = componentes()
        args = ["compatibilidade.py"]
        for nome, contrato in dados.items():
            args.extend(["--" + nome, nome + ":qa", contrato["revisao"]])
        args[-1] = "d" * 64
        saida = io.StringIO()
        with patch("sys.argv", args), patch.object(
            compat, "inspecionar", side_effect=lambda nome, imagem: ("id", dados[nome])
        ), redirect_stderr(saida):
            self.assertEqual(compat.main(), 1)
        self.assertIn("worker: revisão", saida.getvalue())


if __name__ == "__main__":
    unittest.main()
