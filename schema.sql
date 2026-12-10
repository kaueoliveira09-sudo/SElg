-- Estrutura do banco de dados (SQLite)

CREATE TABLE IF NOT EXISTS usuarios (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    nome        TEXT NOT NULL,
    email       TEXT NOT NULL UNIQUE,
    senha_hash  TEXT NOT NULL,
    perfil      TEXT NOT NULL CHECK (perfil IN ('admin', 'operador'))
);

CREATE TABLE IF NOT EXISTS clientes (
    id        INTEGER PRIMARY KEY AUTOINCREMENT,
    nome      TEXT NOT NULL,
    cpf       TEXT NOT NULL UNIQUE,
    email     TEXT NOT NULL UNIQUE,
    telefone  TEXT NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS veiculos (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    placa       TEXT NOT NULL UNIQUE,
    modelo      TEXT NOT NULL,
    cor         TEXT NOT NULL,
    tipo        TEXT NOT NULL CHECK (tipo IN ('Carro', 'Moto')),
    categoria   TEXT NOT NULL DEFAULT '',
    cliente_id  INTEGER NOT NULL REFERENCES clientes (id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS vagas (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    numero  TEXT NOT NULL UNIQUE,
    tipo    TEXT NOT NULL CHECK (tipo IN ('Carro', 'Moto'))
);

CREATE TABLE IF NOT EXISTS movimentacoes (
    id              INTEGER PRIMARY KEY AUTOINCREMENT,
    veiculo_id      INTEGER NOT NULL REFERENCES veiculos (id) ON DELETE RESTRICT,
    vaga_id         INTEGER NOT NULL REFERENCES vagas (id) ON DELETE RESTRICT,
    entrada         TEXT NOT NULL,
    saida           TEXT,             -- vazio enquanto o veículo está estacionado
    valor_centavos  INTEGER           -- calculado na saída
);

-- Um veículo só pode ter UMA movimentação em aberto
CREATE UNIQUE INDEX IF NOT EXISTS uq_veiculo_aberto
    ON movimentacoes (veiculo_id) WHERE saida IS NULL;

-- Uma vaga só pode ter UM veículo por vez
CREATE UNIQUE INDEX IF NOT EXISTS uq_vaga_aberta
    ON movimentacoes (vaga_id) WHERE saida IS NULL;
