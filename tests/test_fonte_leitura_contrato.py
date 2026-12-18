"""Regressao de serializacao da ficha; nao conecta ao metastore."""
import unittest
from decimal import Decimal

from govweb.contratos_fontes import BancoFonteLeitura


class BancoFonteLeituraTest(unittest.TestCase):
    def test_medidas_sql_sao_numeros_e_identidade_e_preservada(self):
        banco = BancoFonteLeitura(
            NomeBanco="Exemplo", DescricaoEstado="ONLINE", ModeloRecuperacao="FULL",
            EhSomenteLeitura=False, EstaCriptografado=False, UsadoMB=Decimal("123.50"),
            TamanhoDadosMB=Decimal("150.25"), LivreMB=Decimal("26.75"),
            MedidoEm=None, RecursoBancoId=7,
        )
        wire = banco.model_dump(mode="json")
        self.assertEqual(wire["RecursoBancoId"], 7)
        self.assertIsInstance(wire["UsadoMB"], float)
        self.assertEqual(wire["UsadoMB"], 123.5)
        self.assertIsInstance(wire["TamanhoDadosMB"], float)
        self.assertIsInstance(wire["LivreMB"], float)

    def test_medidas_ausentes_continuam_nulas(self):
        banco = BancoFonteLeitura(
            NomeBanco="Exemplo", DescricaoEstado=None, ModeloRecuperacao=None,
            EhSomenteLeitura=None, EstaCriptografado=None, UsadoMB=None,
            TamanhoDadosMB=None, LivreMB=None, MedidoEm=None,
        )
        wire = banco.model_dump(mode="json")
        self.assertIsNone(wire["UsadoMB"])
        self.assertIsNone(wire["RecursoBancoId"])


if __name__ == "__main__":
    unittest.main()
