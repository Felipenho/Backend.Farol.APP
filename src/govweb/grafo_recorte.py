"""Orçamento de respostas de grafo, aplicado também a nós externos.

A autorização e a ordenação pertencem à consulta chamadora. Esta função não
busca dados nem converte um recorte parcial em inventário completo.
"""
from __future__ import annotations

MAX_NOS_GRAFO = 150
MAX_ARESTAS_GRAFO = 300


def recortar_relacoes(sementes, arestas, *, limite_nos=MAX_NOS_GRAFO,
                      limite_arestas=MAX_ARESTAS_GRAFO):
    ids = dict.fromkeys(sementes)
    truncado = len(ids) > limite_nos
    ids = dict.fromkeys(list(ids)[:limite_nos])
    retidas = []
    vistas = set()
    for aresta in arestas:
        identidade = (aresta["DeObjetoId"], aresta["ParaObjetoId"], aresta["NomeRestricao"])
        if identidade in vistas:
            continue
        vistas.add(identidade)
        novas = {aresta["DeObjetoId"], aresta["ParaObjetoId"]} - ids.keys()
        if len(retidas) >= limite_arestas or len(ids) + len(novas) > limite_nos:
            truncado = True
            continue
        ids.setdefault(aresta["DeObjetoId"])
        ids.setdefault(aresta["ParaObjetoId"])
        retidas.append(aresta)
    return list(ids), retidas, truncado
