# Sistema de Estacionamento

Aplicação web com **HTML, CSS, JavaScript** (front-end), **Python/Flask** (back-end) e **SQLite** (banco de dados).

## Como executar

1. Instale o Python 3.9 ou mais novo.
2. Abra o terminal na pasta do projeto.
3. Instale o Flask: `pip install -r requirements.txt`
4. Rode: `python app.py`
5. Abra no navegador: <http://127.0.0.1:5000>

No primeiro acesso o sistema pede a criação do **administrador**. O banco `estacionamento.db` é criado automaticamente. Se não houver vagas, o sistema cria A01 a A10 (carro) e M01 a M05 (moto).

## Testes

    python -m unittest discover tests

Os testes usam um banco temporário e não alteram seus dados.

## Estrutura

| Arquivo | O que faz |
|---|---|
| `app.py` | Rotas, login e regras de negócio |
| `validacoes.py` | CPF, e-mail, telefone, senha, placa |
| `banco.py` | Conexão e comandos SQL |
| `schema.sql` | Tabelas, chaves e restrições UNIQUE |
| `templates/` | Telas HTML |
| `static/script.js` | Máscaras e validação no front-end |
| `static/estilo.css` | Aparência |
| `docs/` | Documentação e diagramas |

## Para recomeçar do zero

Feche o sistema e apague o arquivo `estacionamento.db`.
