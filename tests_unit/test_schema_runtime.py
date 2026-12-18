"""A API só inicia com a identidade explícita da baseline consolidada."""
import sys
from contextlib import contextmanager
from types import SimpleNamespace

import pytest

from govweb import servidor


@pytest.mark.parametrize("origem", ["baseline_atual", "v1_historica", "v5_historica", "indisponivel"])
def test_main_recusa_origem_antiga_antes_de_iniciar_api(monkeypatch, capsys, origem):
    eventos = []

    class Cursor:
        def execute(self, sql, *params):
            eventos.append("gate")
            assert sql == (
                "EXEC ctrl.sp_ValidarVersaoSchema "
                "@SequenciaEsperada=?, @ReleaseEsperada=?, @ManifestoEsperado=?"
            )
            assert params == (
                1,
                "farol-v1-20261001",
                "74e5d15c2d9251efaff94623a5428ce12dd8559353171e85e4279c695ab27ebe",
            )
            if origem != "baseline_atual":
                # A procedure antiga não aceita BaselineEsperada. Não basta
                # trocar a expectativa numérica para 1 e aceitar a V1 antiga.
                raise RuntimeError("diagnostico SQL privado")

    @contextmanager
    def cursor():
        try:
            yield Cursor()
        finally:
            eventos.append("cursor liberado")

    def iniciar(*args, **kwargs):
        eventos.append("servidor iniciado")
        assert args == ("govweb.main:app",)
        assert kwargs == {"host": "0.0.0.0", "port": 8000}

    monkeypatch.setattr(servidor, "cursor", cursor)
    monkeypatch.setitem(sys.modules, "uvicorn", SimpleNamespace(run=iniciar))
    if origem == "baseline_atual":
        servidor.main()
        assert eventos == ["gate", "cursor liberado", "servidor iniciado"]
    else:
        with pytest.raises(SystemExit) as erro:
            servidor.main()
        assert erro.value.code == 1
        assert eventos == ["gate", "cursor liberado"]
        saida = capsys.readouterr().err
        assert "release de banco farol-v1-20261001" in saida
        assert "diagnostico SQL privado" not in saida
