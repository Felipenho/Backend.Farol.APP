"""Contrato das funções de endpoint com cursor sentinela; não substitui SQL Server."""
import ast
from pathlib import Path
from types import SimpleNamespace

ORIGEM = Path(__file__).parents[1] / "src/govweb/rotas.py"


def carregar():
    arvore = ast.parse(ORIGEM.read_text())
    funcao = next(n for n in arvore.body if isinstance(n, ast.FunctionDef) and n.name == "catalogo_diagrama")
    funcao.decorator_list = []
    namespace = {
        "__package__": "govweb", "MAX_TABELAS_DIAGRAMA": 80,
        "Query": lambda default=None, **kwargs: default, "Depends": lambda value: None,
        "obter_usuario_atual": object(), "HTTPException": RuntimeError,
    }
    exec(compile(ast.Module(body=[funcao], type_ignores=[]), str(ORIGEM), "exec"), namespace)
    return namespace


class Cursor:
    def __init__(self):
        self.rows = []
        self.sql = []

    def execute(self, sql, *params):
        assert sql.count("?") == len(params), (sql, params)
        self.sql.append(sql)
        if "COUNT(DISTINCT c.ObjetoId)" in sql:
            self.rows = [(10000,)]
        elif "TOP (80)" in sql:
            assert "NomeObjeto = ?" in sql
            self.rows = [{"ObjetoId": 1, "NomeObjeto": "Foco", "RecursoBancoId": 1}]
        elif "TOP (301)" in sql:
            assert "ACL_RELACAO" in sql and "ACL_LEITURA" in sql
            self.rows = [{"DeObjetoId": 1, "ParaObjetoId": i, "NomeRestricao": f"FK{i}",
                          "Definicao": None, "ObjetoReferenciado": f"Externo{i}"} for i in range(2, 303)]
        elif "SELECT DISTINCT c.ObjetoId" in sql:
            self.rows = [{"ObjetoId": 1, "NomeObjeto": "Foco", "RecursoBancoId": 1}]
        elif "WITH colunas_recorte" in sql:
            assert "OrdemNoCartao <= 12" in sql
            self.rows = [{"ObjetoId": 1, "NomeColuna": f"Col{i}", "TipoCompleto": "int",
                          "PosicaoOrdinal": i, "ColunaId": i, "privacidade_disponivel": True,
                          "TotalColunas": 1024, "OrdemNoCartao": i} for i in range(1, 13)]
        elif "pub.vColunasSensiveis" in sql:
            self.rows = []
        else:
            raise AssertionError(sql)
        return self

    def fetchone(self):
        return self.rows[0]

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


def test_foco_grande_teto_inclui_externos_e_cartao_declara_colunas_omitidas():
    ns = carregar()
    cur = Cursor()
    ns.update({
        "leitura_snapshot": lambda: cur,
        "exigir_em_algum_escopo": lambda *a, **kw: None,
        "resolver_contexto_fonte": lambda *a, **kw: None,
        "_resolver_nome_fonte": lambda *a: 7,
        "predicado_banco": lambda *a: ("ACL_LEITURA = ?", [99]),
        "_predicado_restricao": lambda *a: ("ACL_RELACAO = ?", [98]),
        "linhas_como_dict": lambda cursor: cursor.rows,
    })
    resultado = ns["catalogo_diagrama"]("Banco", "dbo", 7, None, "Foco", 2, SimpleNamespace())
    assert len(resultado["tabelas"]) == resultado["limite_nos"] == 150
    assert len(resultado["arestas"]) <= resultado["limite_arestas"] == 300
    assert resultado["truncado"] and resultado["total_tabelas"] == 10000
    tabela = next(t for t in resultado["tabelas"] if not t["externa"])
    assert tabela["total_colunas"] == 1024 and tabela["colunas_truncadas"]
    assert len(tabela["colunas"]) == 12
    assert resultado["pii"] is None
    ids = {t["ObjetoId"] for t in resultado["tabelas"]}
    assert all(a["DeObjetoId"] in ids and a["ParaObjetoId"] in ids for a in resultado["arestas"])
    assert not any("todas_arestas" in sql for sql in cur.sql)
