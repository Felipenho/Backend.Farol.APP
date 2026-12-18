from govweb.grafo_recorte import recortar_relacoes


def aresta(de, para, nome="FK"):
    return {"DeObjetoId": de, "ParaObjetoId": para, "NomeRestricao": nome}


def test_fanout_externo_respeita_teto_total_e_preserva_pontas():
    ids, relacoes, parcial = recortar_relacoes([1], [aresta(1, i) for i in range(2, 510)])
    assert len(ids) == 150 and len(relacoes) == 149 and parcial
    assert all(a["DeObjetoId"] in ids and a["ParaObjetoId"] in ids for a in relacoes)


def test_teto_exato_nao_declara_perda_e_mais_uma_relacao_declara():
    base = [aresta(1, 2, f"FK{i}") for i in range(300)]
    ids, relacoes, parcial = recortar_relacoes([1], base)
    assert ids == [1, 2] and len(relacoes) == 300 and not parcial
    assert recortar_relacoes([1], base + [aresta(2, 1)])[2]


def test_multiplas_fks_ciclo_e_autorrelacao_nao_colidem():
    base = [aresta(1, 2, "A"), aresta(1, 2, "B"), aresta(2, 1), aresta(1, 1)]
    ids, relacoes, parcial = recortar_relacoes([1], base + base)
    assert ids == [1, 2] and relacoes == base and not parcial


def test_sem_espaco_para_no_novo_ainda_retém_aresta_entre_nos_existentes():
    ids, relacoes, parcial = recortar_relacoes([1, 2], [aresta(1, 3), aresta(1, 2)], limite_nos=2)
    assert ids == [1, 2] and relacoes == [aresta(1, 2)] and parcial
