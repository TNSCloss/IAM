# IAM — Validador & Gerador de Entropia de Credenciais

> **EN:** Credential entropy validator aligned with ISO/IEC 27001:2022 and NIST SP 800-63B, with HIBP k-Anonymity. One Python core, three interfaces: CLI, Desktop and Web.

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![ISO/IEC 27001](https://img.shields.io/badge/ISO%2FIEC-27001%3A2022-1F4E79)](https://www.iso.org/standard/75106.html)
[![NIST SP 800-63B](https://img.shields.io/badge/NIST-SP%20800--63B-2E7D32)](https://pages.nist.gov/800-63-3/sp800-63b.html)
[![Tests](https://img.shields.io/badge/tests-7%20passing-10b981)](tests/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

---

## Índice

- [O problema que este projeto resolve](#-o-problema-que-este-projeto-resolve)
- [Funcionalidades](#-funcionalidades)
- [Arquitetura](#-arquitetura)
- [Estrutura de pastas](#-estrutura-de-pastas)
- [Requisitos e instalação](#-requisitos-e-instalação)
- [Como usar](#-como-usar)
  - [CLI](#cli)
  - [Desktop (Tkinter)](#desktop-tkinter)
  - [Web (navegador)](#web-navegador)
- [Como a conta é feita (exemplo passo a passo)](#-como-a-conta-é-feita-exemplo-passo-a-passo)
- [Critérios de decisão](#-critérios-de-decisão)
- [Segurança e privacidade](#-segurança-e-privacidade)
- [Solução de problemas / FAQ](#-solução-de-problemas--faq)
- [Roadmap](#-roadmap)
- [Contribuindo](#-contribuindo)
- [Licença](#-licença)

---

## 🎯 O problema que este projeto resolve

A maioria das políticas de senha ainda usa a regra *"mínimo de 8 caracteres, uma maiúscula, um número e um símbolo"*. Ela é fácil de burlar: **`P@ssw0rd123!` atende a tudo isso** e ainda assim já apareceu em inúmeros vazamentos de dados.

Este projeto mede a **força real** da credencial, não a aparência dela:

1. calcula a entropia usando o alfabeto **efetivamente presente** na senha;
2. penaliza padrões previsíveis (termos de dicionário, repetições, anos);
3. consulta o **Have I Been Pwned (HIBP)** por **k-Anonymity** — a senha nunca sai da máquina;
4. converte tudo em uma decisão de conformidade para dois perfis: **usuário comum** e **conta privilegiada (PAM)**.

É uma ferramenta de apoio à governança (GRC), não um cofre de senhas. Ela **não armazena** nenhuma credencial.

---

## ✨ Funcionalidades

| Recurso | O que faz |
|---|---|
| Entropia teórica | `E = L × log₂(R)`, onde `L` é o comprimento e `R` o tamanho do pool de caracteres |
| Entropia efetiva | Aplica penalizações e bônus sobre a entropia teórica |
| Penalizações NIST | Termo de dicionário **−25 bits**, repetição de 3+ caracteres **−12 bits**, ano (19xx/20xx) **−15 bits** |
| Bônus de passphrase | **+10 bits** para credenciais ≥ 16 caracteres sem nenhum alerta |
| k-Anonymity | Envia só os **5 primeiros caracteres do SHA-1** ao HIBP, com `Add-Padding: true` |
| Bloqueio por vazamento | Se a senha vazou, a entropia efetiva vai a **0** e o cadastro é reprovado |
| Fail-open controlado | Se a API do HIBP estiver fora, a avaliação local continua e um aviso de auditoria é emitido |
| Gerador CSPRNG | `secrets` no Python e `crypto.getRandomValues` na web — **nunca** `random` |
| Gerador de passphrases | Palavras da wordlist + sufixo numérico de 2 dígitos |
| Três interfaces | CLI, Desktop (Tkinter) e Web, todas sobre o **mesmo núcleo Python** |
| Zero dependências | Só biblioteca padrão do Python 3.10+ |

---

## 🏗️ Arquitetura

A decisão de design mais importante: existe **um único núcleo de regras** (`iam_validator/`). CLI e Desktop importam diretamente dele; a Web reimplementa as mesmas regras em JavaScript para rodar 100% no navegador.

```mermaid
flowchart TB
    subgraph Core["📦 iam_validator — núcleo único"]
        CONST[constantes.py<br/>limiares, wordlist, termos proibidos]
        MODELO[modelos.py<br/>ResultadoEntropia]
        HIBP[hibp.py<br/>k-Anonymity via urllib]
        VAL[validador.py<br/>regras de entropia]
        GEN[gerador.py<br/>CSPRNG]
        CONST --> VAL
        CONST --> GEN
        MODELO --> VAL
        HIBP --> VAL
    end

    VAL --> CLI["💻 cli.py<br/>linha de comando"]
    GEN --> CLI
    VAL --> DESK["🖥️ desktop_app.py<br/>Tkinter"]
    GEN --> DESK
    VAL -.->|"mesmas regras, portadas para JS"| WEB["🌐 web/index.html<br/>Web Crypto API"]
```

**Por que isso importa:** para mudar um limiar ou uma penalidade, você edita
`constantes.py` / `validador.py` uma única vez. CLI e Desktop já estão atualizados.

---

## 📁 Estrutura de pastas

```text
IAM/
├── iam_validator/            # núcleo compartilhado
│   ├── __init__.py           # API pública do pacote
│   ├── __main__.py           # entrada da CLI (python -m iam_validator)
│   ├── constantes.py         # limiares, termos proibidos, wordlist, símbolos
│   ├── modelos.py            # dataclass ResultadoEntropia
│   ├── hibp.py               # cliente k-Anonymity (urllib)
│   ├── validador.py          # ValidadorEntropiaIAM
│   └── gerador.py            # GeradorCredenciaisIAM
├── cli.py                    # atalho da CLI
├── desktop_app.py            # interface gráfica Tkinter
├── python.png                # logo oficial usado no desktop
├── web/
│   ├── index.html            # interface web (arquivo único)
│   └── python.png            # logo oficial usado na web
├── tests/
│   └── test_validador.py     # 7 testes unitários
├── requirements.txt
├── LICENSE
└── README.md
```

Os três arquivos `.md` originais do Obsidian foram mantidos no diretório como
referência documental. Eles **não** são usados em runtime.

---

## ⚙️ Requisitos e instalação

- **Python 3.10 ou superior** (usa `list[str]` e `str | None` nas anotações)
- **Nenhum pacote externo obrigatório.** Tudo é biblioteca padrão: `urllib`, `secrets`, `tkinter`, `argparse`, `dataclasses`, `math`, `re`.
- O app desktop precisa do Tkinter (já vem no instalador oficial do Python para Windows).
- Para a API do HIBP é necessária conexão com a internet — mas o projeto funciona sem ela (fail-open).

```powershell
git clone <url-do-seu-repositorio>.git IAM
cd IAM

# Confira que está tudo certo
python -m unittest discover -s tests -v
```

Saída esperada:

```text
Ran 7 tests in 0.001s

OK
```

> Não há `pip install` necessário. Se quiser gerar um `.exe`, aí sim instale o PyInstaller (veja o [roadmap](#-roadmap)).

---

## 🚀 Como usar

### CLI

A forma mais direta. Serve para auditoria pontual ou para integrar em pipelines (via `--json`).

```powershell
python cli.py "K#9mPx!2vQ@zL$7nR8*wQ4%b"
```

**Parâmetros:**

| Parâmetro | Descrição |
|---|---|
| `senha` | Credencial a avaliar (argumento posicional, opcional) |
| `-g N`, `--gerar-senha N` | Gera uma senha aleatória de `N` caracteres e já a avalia |
| `-p N`, `--gerar-passphrase N` | Gera uma passphrase com `N` palavras e já a avalia |
| `--no-hibp` | Não consulta a API externa (avaliação 100% local) |
| `--json` | Saída em JSON, ideal para scripts e APIs |
| `-h`, `--help` | Mostra a ajuda |

**Exemplos:**

```powershell
# Avaliar consultando o HIBP (padrão)
python cli.py "MinhaSenha@2026"

# Avaliar sem sair da máquina
python cli.py "cavalo bateria prego correto janela" --no-hibp

# Gerar uma senha PAM de 22 caracteres
python cli.py -g 22

# Gerar passphrase de 5 palavras
python cli.py -p 5

# Integrar com outra ferramenta
python cli.py "P@ssw0rd123!" --json

# Forma equivalente, pelo módulo
python -m iam_validator "Mudar@2026"
```

**Saída padrão:**

```text
==============================================================
VALIDADOR DE ENTROPIA IAM — ISO 27001 / NIST SP 800-63B
==============================================================
Credencial : cavalo bateria prego correto janela
Status     : MUITO FORTE (Conformidade PAM/Crítico)
Entropia   : 176.42 bits efetivos / 166.42 bits teóricos
Pool / tam.: 27 caracteres / 35 posições
Vazamentos : 0
Usuário    : APROVADA (>= 80 bits)
PAM        : APROVADA (>= 128 bits)
Alertas: nenhum.
==============================================================
```

**Saída JSON** (`--json`):

```json
{
  "entropia_teorica_bits": 65.7,
  "entropia_efetiva_bits": 25.7,
  "tamanho_pool": 95,
  "comprimento": 10,
  "ocorrencias_vazamento": 0,
  "nivel_conformidade": "CRÍTICO (Rejeitada)",
  "aprovada_usuario_comum": false,
  "aprovada_conta_privilegiada": false,
  "alertas": [
    "Contém termo previsível ou de dicionário ('mudar').",
    "Contém padrão de ano calendário."
  ]
}
```

> Se você não passar nenhuma credencial, a CLI pede a entrada interativamente.
> Em um terminal conectado a um script, use `--json` com a senha como argumento.

---

### Desktop (Tkinter)

Interface gráfica em tema escuro, com barra de título estilo macOS, cards
arredondados e painel de log com timestamp. Abre já com uma passphrase de
exemplo para mostrar o estado aprovado.

```powershell
python desktop_app.py
```

**Como usar:**

1. Digite ou cole uma credencial no campo "Nome da Passphrase:". A avaliação local acontece após 300 ms de inatividade (*debounce*).
2. Enquanto a consulta ao HIBP acontece, o card "Vazamentos" mostra `Consultando HIBP...` e depois é atualizado — sem travar a janela, porque a chamada roda em uma *thread* separada.
3. O botão **⋮** no canto superior direito abre o menu com: geradores (senha PAM, passphrase PAM e Corp), quatro presets de auditoria, **Mostrar/Ocultar**, **Copiar** e **Limpar log**.
4. Na barra de título, os pontos **vermelho / amarelo / verde** fecham, minimizam e maximizam a janela. Arraste a barra para mover a janela.
5. O painel **Alert Logs** registra cada avaliação com data/hora. Por padrão a credencial é mascarada; para reproduzir o mockup com o texto completo, mude `MASCARA_LOG` para `False` no topo de `desktop_app.py`.

**O que cada indicador significa:**

| Indicador | Significado |
|---|---|
| Cards 2×2 | Entropia efetiva/teórica, vazamentos, aprovação de usuário e de PAM |
| Barra colorida | Entropia efetiva dividida por 140 bits (teto visual); verde ≥ 80, amarelo ≥ 60, vermelho abaixo disso |
| Conta Usuário Comum | ✓ se ≥ 80 bits e sem vazamento |
| Conta Privilegiada / PAM | ✓ se ≥ 128 bits e sem vazamento |
| Alert Logs | Linhas com `AAAA/MM/DD HH:MM:SS - ...` para avaliação e resultado |

---

### Web (navegador)

É um arquivo HTML único, sem build, sem servidor e sem dependências.

**Como usar:**

1. Navegue até `web/` e dê duplo clique em `index.html` (ou arraste para uma aba do navegador).
2. A página abre com a mesma passphrase de exemplo do desktop e o mesmo visual: barra de título estilo macOS, cards 2×2, campo de credencial, barra de força e **Alert Logs** com timestamp.
3. Digite uma senha — a avaliação local aparece na hora e a consulta ao HIBP complementa em segundo plano (com timeout de 3 s).
4. O botão **⋮** agrupa geradores, presets, mostrar/ocultar, copiar e limpar log. O ponto verde da barra de título alterna o modo maximizado.

**Diferenças em relação ao Python:**

- O cálculo do SHA-1 usa `crypto.subtle.digest` (Web Crypto API).
- Os números aleatórios vêm de `crypto.getRandomValues` com *rejection sampling* + Fisher-Yates.
- As regras de entropia são uma **porta manual** das mesmas regras do Python, mantidas em `ValidadorEntropiaIAM` dentro do `<script>`.
- O botão **Copiar** usa a Clipboard API; em alguns navegadores ela exige permissão/HTTPS. Se não funcionar com `file://`, selecione o texto e copie manualmente.
- O log masking também é controlado por `MASCARA_LOG` (no `<script>`).

> 🌐 A página roda localmente. A única requisição de rede é a consulta k-Anonymity ao HIBP.

---

## 🧮 Como a conta é feita (exemplo passo a passo)

Vamos usar `Mudar@2026` com `--no-hibp`:

| Etapa | Cálculo | Resultado |
|---|---|---|
| 1. Comprimento `L` | 10 caracteres | `L = 10` |
| 2. Pool `R` | minúsculas (26) + maiúsculas (26) + dígitos (10) + símbolos (33) | `R = 95` |
| 3. Entropia teórica | `10 × log₂(95)` | **65,70 bits** |
| 4. Penalidade: termo previsível | `mudar` está na lista → −25 | 40,70 |
| 5. Penalidade: ano | `2026` casa com `20\d{2}` → −15 | **25,70 bits** |
| 6. Bônus de passphrase | `L < 16` → não se aplica | 25,70 |
| 7. Classificação | `25,70 < 32` | **CRÍTICO (Rejeitada)** |

Resultado: reprovada para usuário comum e para PAM.

Agora `cavalo bateria prego correto janela`:

| Etapa | Cálculo | Resultado |
|---|---|---|
| Pool | minúsculas (26) + espaço (1) | `R = 27` |
| Teórica | `35 × log₂(27)` | **166,42 bits** |
| Penalidades | nenhuma | 166,42 |
| Bônus passphrase | `35 ≥ 16` e sem alertas → +10 | **176,42 bits** |
| Classificação | `≥ 128` | **MUITO FORTE (PAM/Crítico)** |

> ℹ️ Por isso a entropia efetiva pode aparecer **maior** que a teórica: o bônus NIST de passphrase é somado após o cálculo base. Não é um erro.

---

## 📊 Critérios de decisão

| Nível | Entropia efetiva | Interpretação |
|---|---|---|
| 🔴 CRÍTICO (Rejeitada) | < 32 bits **ou vazada** | Bloquear cadastro |
| 🟠 FRACO | 32 – 59 bits | Bloquear cadastro |
| 🟡 MÉDIO | 60 – 79 bits | Insuficiente para uso corporativo |
| 🟢 FORTE | 80 – 127 bits | Conformidade padrão |
| 🔵 MUITO FORTE | ≥ 128 bits | Conformidade PAM / contas críticas |

**Limiares de aprovação:**

- Usuário comum: **≥ 80 bits** (`MIN_BITS_USUARIO`)
- Conta privilegiada / PAM: **≥ 128 bits** (`MIN_BITS_PRIVILEGIADO`)

Se a credencial apareceu em vazamento, a entropia efetiva é **anulada (0.0)**
e ambos os campos de aprovação viram `false`, independentemente do tamanho.

---

## 🔐 Segurança e privacidade

- **Nenhuma senha é transmitida ao HIBP.** Apenas os 5 primeiros caracteres do hash SHA-1, com `Add-Padding: true` para dificultar análise de tráfego.
- A comparação dos sufixos é feita **localmente**, em memória.
- Se a API externa falhar, o sistema adota **fail-open controlado**: não bloqueia o usuário, mas inclui um aviso em `alertas` para fins de auditoria.
- O gerador usa `secrets` / `crypto.getRandomValues`, nunca `random`.
- Geração de senha garante pelo menos um caractere de cada classe (minúscula, maiúscula, dígito, símbolo) antes de embaralhar com Fisher-Yates criptograficamente seguro.
- A lista `TERMOS_PROIBIDOS` é apenas uma amostra. Em produção, integre um **Bloom filter**, a base **HIBP** e o dicionário corporativo de termos proibidos.
- **O projeto não armazena credenciais** e não faz persistência em disco. O log do desktop registra apenas a credencial mascarada por padrão (`MASCARA_LOG = True`).

---

## 🛠️ Solução de problemas / FAQ

**A CLI mostra `?` no lugar de acentos.**
→ A saída é forçada em UTF-8 em `__main__.py`. Em terminais muito antigos, rode `chcp 65001` antes do comando ou use o Windows Terminal.

**"Python não é reconhecido" no Windows.**
→ Instale o Python 3.10+ marque a opção *Add Python to PATH* durante a instalação.

**O app desktop não abre / erro `No module named tkinter`.**
→ Reinstale o Python pelo instalador oficial e habilite a opção *tcl/tk and IDLE*.

**Todos os testes falham com `ModuleNotFoundError: iam_validator`.**
→ Rode sempre a partir da raiz do projeto (`cd IAM`) e use `python -m unittest discover -s tests -v`.

**O campo "Vazamentos" fica em "Consultando HIBP..." para sempre.**
→ A API pode estar lenta ou sem internet. Após o timeout de 3 s, o resultado local é mantido e um aviso aparece na área de alertas. Use `--no-hibp` na CLI para ignorar a consulta.

**Por que `P@ssw0rd123!` não foi bloqueado quando uso `--no-hibp`?**
→ Sem a consulta externa, o projeto vê apenas a entropia (78,84 bits, nível MÉDIO). O bloqueio por vazamento depende do HIBP.

**Posso usar em produção?**
→ O núcleo é adequado como base, mas a lista de termos proibidos e a wordlist precisam ser substituídas por bases corporativas robustas antes de uso em ambiente crítico.

---

## 🗺️ Roadmap

- [ ] API REST com FastAPI reaproveitando o mesmo núcleo
- [ ] CI com GitHub Actions rodando os 7 testes a cada push
- [ ] Wordlist ampliada e entropia Diceware por palavra
- [ ] Cache local / base corporativa de senhas proibidas
- [ ] Relatório de auditoria em CSV/JSON para o time de GRC
- [ ] Empacotamento `.exe` com PyInstaller
- [ ] Testes de propriedade para o gerador (unicidade, classes presentes)

---

## 🤝 Contribuindo

1. Faça um fork e crie uma branch: `git checkout -b feature/minha-melhoria`.
2. Para alterar uma **regra de negócio**, edite apenas `iam_validator/validador.py` e/ou `iam_validator/constantes.py`.
3. Se a mudança alterar a Web, replique-a no `<script>` de `web/index.html`.
4. Rode os testes:

```powershell
python -m unittest discover -s tests -v
```

5. Abra um pull request descrevendo o impacto nos limiares.

Ao adicionar uma penalização, inclua também um teste em `tests/test_validador.py`.

---

## 📄 Licença

Distribuído sob a licença MIT. Veja [`LICENSE`](LICENSE).

> ⚠️ Antes do primeiro commit: substitua `IAM Project Contributors` pelo seu nome no `LICENSE` e troque `<url-do-seu-repositorio>` pelo endereço real do repositório.
