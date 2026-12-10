"""Conexão com o banco de dados SQLite."""
import sqlite3
from pathlib import Path

from flask import current_app, g

PASTA = Path(__file__).parent


def conectar():
    """Abre uma conexão por requisição e a reaproveita."""
    if "db" not in g:
        g.db = sqlite3.connect(current_app.config["BANCO"])
        g.db.row_factory = sqlite3.Row            # permite usar linha["nome"]
        g.db.execute("PRAGMA foreign_keys = ON")  # liga as chaves estrangeiras
    return g.db


def fechar(erro=None):
    db = g.pop("db", None)
    if db is not None:
        db.close()


def consultar(sql, parametros=()):
    """SELECT que devolve várias linhas."""
    return conectar().execute(sql, parametros).fetchall()


def consultar_um(sql, parametros=()):
    """SELECT que devolve uma linha (ou None)."""
    return conectar().execute(sql, parametros).fetchone()


def executar(sql, parametros=()):
    """INSERT, UPDATE ou DELETE. Os '?' protegem contra SQL Injection."""
    db = conectar()
    with db:  # faz commit se der certo e rollback se der erro
        return db.execute(sql, parametros)


def criar_tabelas():
    db = conectar()
    db.executescript((PASTA / "schema.sql").read_text(encoding="utf-8"))
    # Bancos criados antes das categorias ganham a coluna sem perder os dados
    colunas = [c["name"] for c in db.execute("PRAGMA table_info(veiculos)")]
    if "categoria" not in colunas:
        executar("ALTER TABLE veiculos ADD COLUMN categoria TEXT NOT NULL DEFAULT ''")


def criar_vagas_iniciais():
    """Se não houver nenhuma vaga, cria A01 a A10 (carro) e M01 a M05 (moto)."""
    if consultar_um("SELECT 1 FROM vagas"):
        return
    vagas = [(f"A{n:02}", "Carro") for n in range(1, 11)]
    vagas += [(f"M{n:02}", "Moto") for n in range(1, 6)]
    db = conectar()
    with db:
        db.executemany("INSERT INTO vagas (numero, tipo) VALUES (?, ?)", vagas)

