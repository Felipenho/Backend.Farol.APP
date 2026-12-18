"""Projecoes administrativas limitadas pela autoridade atual (ADR-0046).

O escopo de gestao e independente da leitura do catalogo. Listas aplicam a
decisao sobre a atribuicao inteira antes de contar e paginar.
"""
from __future__ import annotations

from datetime import UTC, datetime

from . import hierarquia_administrativa as hierarquia
from .acesso_http import atribuicao_de_registro
from .autorizacao import Acao, Perfil, Recurso, TipoEscopo
from .db import linhas_como_dict
from .delegacao import avaliar_revogacao


def global_no_instante(ator, agora=None):
    if ator.politica is None:
        return ator.eh_admin()
    return ator.politica.avaliar(Acao.ADMIN_PERMISSOES, Recurso(TipoEscopo.GLOBAL),
                                agora=agora or datetime.now(UTC)).permitido


def autoridades(ator, agora=None):
    instante = agora or datetime.now(UTC)
    if ator.politica is None or not ator.politica.pessoa_ativa:
        return ()
    return tuple(a for a in ator.politica.atribuicoes
                 if a.perfil in {Perfil.ADMINISTRADOR, Perfil.ADMIN_ESCOPO} and a.vigente(instante))


def pode_gerir(ator, recurso, agora=None):
    if ator.politica is None:
        return ator.eh_admin()
    return ator.politica.avaliar(Acao.PERMISSOES_GERIR, recurso,
                                agora=agora or datetime.now(UTC)).permitido


def _recurso_atribuicao(registro, atribuicao):
    e = atribuicao.escopo
    return Recurso(e.tipo,
                   ambiente=(e.ambiente if e.tipo == TipoEscopo.AMBIENTE else
                             registro["AmbienteResolvido"] if e.tipo in {TipoEscopo.FONTE, TipoEscopo.BANCO}
                             else None),
                   fonte_id=registro["FonteResolvida"] if e.tipo == TipoEscopo.BANCO else e.fonte_id,
                   credencial_id=e.credencial_id, recurso_banco_id=e.recurso_banco_id)


def listar_atribuicoes(cur, ator, *, q, pagina, tamanho):
    revisao = int(cur.execute("SELECT Revisao FROM web.PoliticaAcesso WHERE PoliticaId=1").fetchval())
    # ACL e configuracao administrativa, nao fatos de catalogo. A decisao pura
    # percorre os registros administrativos e so entao conta/pagina. Nunca
    # devolve dados de grants cujo poder integral o delegado nao pode gerir.
    cur.execute(
        "SELECT a.*,COALESCE(p.Rotulo,g.Nome) AS Destinatario,"
        "f.NomeFonte AS FonteNome,f.FonteId AS FonteResolvida,f.Ambiente AS AmbienteResolvido,"
        "c.NomeCredencial AS CredencialNome,b.NomeBanco AS BancoNome,"
        "b.EncerradoEm AS BancoEncerradoEm "
        "FROM web.AtribuicaoAcesso a LEFT JOIN web.Pessoa p ON p.PessoaId=a.PessoaId "
        "LEFT JOIN web.GrupoAcesso g ON g.GrupoId=a.GrupoId "
        "LEFT JOIN pub.vRecursoBancoGeracao b ON b.RecursoBancoId=a.RecursoBancoId "
        "LEFT JOIN ctrl.Fonte f ON f.FonteId=COALESCE(a.FonteId,b.FonteId) "
        "LEFT JOIN ctrl.Credencial c ON c.CredencialId=a.CredencialId "
        "WHERE COALESCE(p.Rotulo,g.Nome) LIKE ? ORDER BY a.AtribuicaoId DESC", f"%{q}%",
    )
    registros = linhas_como_dict(cur)
    agora = datetime.now(UTC)
    global_ = global_no_instante(ator, agora)
    proprietario = hierarquia.proprietario_no_cursor(cur, ator)
    ancoras = hierarquia.ancoras_no_cursor(cur) if proprietario else {}
    conta_local = cur.execute("SELECT PessoaId FROM authlocal.Conta WHERE Id=1").fetchval()
    conta_local = str(conta_local).lower() if conta_local is not None else None
    itens = []
    for registro in registros:
        a = atribuicao_de_registro(registro)
        if global_:
            permitido = True
        else:
            permitido = avaliar_revogacao(ator.politica, a, _recurso_atribuicao(registro, a),
                                          agora=agora).permitido
        if not permitido:
            continue
        pessoa_local = registro["PessoaId"] is not None and str(registro["PessoaId"]).lower() == conta_local
        motivo = hierarquia.motivo_revogacao(
            registro, proprietario=proprietario, pessoa_local=pessoa_local, ancoras=ancoras,
        )
        item = {
            "id": a.atribuicao_id,
            "pessoa_id": str(registro["PessoaId"]).lower() if registro["PessoaId"] is not None else None,
            "grupo_id": registro["GrupoId"], "destinatario": registro["Destinatario"],
            "perfil": a.perfil.value, "tipo_escopo": a.escopo.tipo.value,
            "ambiente_sigla": a.escopo.ambiente, "fonte_id": a.escopo.fonte_id,
            "fonte_nome": registro["FonteNome"], "credencial_id": a.escopo.credencial_id,
            "credencial_nome": registro["CredencialNome"], "criada_em": registro["CriadaEm"],
            "valida_ate": a.valida_ate, "revogada_em": registro["RevogadaEm"],
            "recurso_banco_id": a.escopo.recurso_banco_id, "banco_nome": registro["BancoNome"],
            "fonte_resolvida_id": registro["FonteResolvida"],
            "ambiente_resolvido": registro["AmbienteResolvido"],
            "banco_encerrado": registro["BancoEncerradoEm"] is not None,
            "ambiente_limite": a.ambiente_limite, "invalidada_em": a.invalidada_em,
            "motivo_invalidacao": registro["MotivoInvalidacao"],
            "autoridade_id": registro["AutoridadeId"],
            "concedida_por_pessoa_id": registro["ConcedidaPorPessoaId"],
            "delegacao": ({"perfis": sorted(p.value for p in a.delegacao.perfis),
                           "pode_subdelegar": a.delegacao.pode_subdelegar}
                          if a.delegacao is not None else None),
            "pode_revogar": motivo is None,
            "motivo_bloqueio_revogacao": motivo, "proprietario_local": pessoa_local,
        }
        itens.append(item)
    inicio = (pagina - 1) * tamanho
    return {"itens": itens[inicio:inicio + tamanho], "total": len(itens),
            "pagina": pagina, "tamanho": tamanho, "revisao": revisao}
