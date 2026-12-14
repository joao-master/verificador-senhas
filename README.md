# Verificador e gerador de senhas seguras

Ferramenta em Python, feita por João Bastos, para verificar a força de
senhas e gerar senhas fortes. Segurança da informação é a área das
minhas pós-graduações em cybersecurity.

O programa verifica a força de uma senha, explica o porquê em português
claro e gera senhas fortes e aleatórias. Tudo roda localmente, no seu
computador: nenhuma senha é salva, enviada ou compartilhada.

## O que ele faz

- **Verifica a força de uma senha:** tamanho, letras maiúsculas e
  minúsculas, números e símbolos.
- **Dá uma nota de 0 a 100** e um nível: Muito fraca, Fraca, Média,
  Forte ou Muito forte.
- **Alerta para padrões fracos:** senhas muito comuns (ex.: `123456`,
  `senha`, `qwerty`), sequências (`123`, `abc`), caracteres repetidos
  e anos.
- **Dá sugestões concretas** para melhorar a senha.
- **Estima a entropia (em bits)** e o tempo para quebrar a senha por
  força bruta, em linguagem simples.
- **Gera senhas fortes e aleatórias** com tamanho e tipos de caracteres
  configuráveis, usando o módulo `secrets` do Python.

## Requisitos

- Python 3.8 ou superior.
- Somente biblioteca padrão — não precisa instalar nada.

## Como rodar

Verificar uma senha:

```bash
python main.py --check "minha-senha-aqui"
```

Gerar uma senha forte de 16 caracteres (padrão):

```bash
python main.py --generate
```

Gerar uma senha de 20 caracteres, sem símbolos:

```bash
python main.py --generate --length 20 --no-symbols
```

Modo interativo (a senha digitada não aparece na tela):

```bash
python main.py
```

Outras opções do gerador: `--no-digits`, `--no-uppercase`,
`--no-lowercase`.

## Exemplo de uso

```bash
$ python main.py --check "senha123"
Força: Muito fraca — 11/100
Entropia: 41.4 bits
Tempo estimado para quebrar por força bruta: cerca de 5 minutos

$ python main.py --generate --length 16
Senha gerada (16 caracteres): k7#Qm2!vR9@pL4x
Força: Muito forte — 100/100
```

## Testes

```bash
python -m unittest test_verificador -v
```

Os testes cobrem: senha fraca comum, senha forte, sugestão de tamanho,
entropia, tamanho e tipos da senha gerada, geração sem símbolos e
tamanho mínimo.

## Notas de segurança

- Esta é uma ferramenta educacional. Não é uma auditoria de segurança
  profissional e não garante que uma senha seja inviolável.
- A estimativa de tempo de quebra assume um atacante testando
  10 bilhões de senhas por segundo. O tempo real depende do atacante,
  do vazamento de dados e de outros fatores.
- **Nunca reutilize a mesma senha em vários serviços.** Use uma senha
  única para cada conta, de preferência guardada num gerenciador de
  senhas.
- **Nunca compartilhe suas senhas** nem as guarde em arquivos de texto,
  planilhas ou mensagens.
- O programa não grava nenhuma senha em disco.
