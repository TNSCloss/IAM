# IAM — Validador & Gerador de Entropia de Credenciais

> **EN:** Credential entropy validator aligned with ISO/IEC 27001:2022 and NIST SP 800-63B, with HIBP k-Anonymity. One Python core, four interfaces: CLI, Desktop GTK4 (with Tkinter fallback) and Web.

[![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![ISO/IEC 27001](https://img.shields.io/badge/ISO%2FIEC-27001%3A2022-1F4E79)](https://www.iso.org/standard/75106.html)
[![NIST SP 800-63B](https://img.shields.io/badge/NIST-SP%20800--63B-2E7D32)](https://pages.nist.gov/800-63-3/sp800-63b.html)
[![GTK4](https://img.shields.io/badge/UI-GTK4%20%2B%20Tkinter%20fallback-6A5ACD)](gtk_app.py)
[![Tests](https://img.shields.io/badge/tests-25%20passing-10b981)](tests/)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

---

## 🎯 O problema que este projeto resolve

A maioria das políticas de senha ainda usa a regra *"mínimo de 8 caracteres, uma maiúscula, um número e um símbolo"*. Ela é fácil de burlar: **`P@ssw0rd123!` atende a tudo isso** e ainda assim é previsível.

Este projeto mede a **força real** da credencial, não a aparência dela:

1. calcula a entropia usando o alfabeto **efetivamente presente** na senha;
2. penaliza padrões previsíveis (dicionário, leetspeak como `P@ssw0rd`, repetições, sequências, anos e dados do contexto);
3. consulta o **Have I Been Pwned (HIBP)** por **k-Anonymity** — a senha nunca sai da máquina;
4. converte tudo em uma decisão de conformidade para **usuário comum** e **conta privilegiada (PAM)**;
5. devolve pontuação 0–100, alertas e recomendações acionáveis.

É uma ferramenta de apoio à governança (GRC), não um cofre de senhas. Ela **não armazena** credenciais.

---

## ✨ Funcionalidades

| Recurso | O que faz |
|---|---|
| Entropia teórica | `E = L × log₂(R)`, onde `L` é o comprimento e `R` o tamanho do pool |
| Entropia efetiva | Aplica penalizações e bônus sobre a entropia teórica |
| Penalizações NIST | Termo de dicionário/leetspeak **−25 bits**, contexto pessoal **−25 bits**, repetição de 3+ caracteres **−12 bits**, bloco repetido **−12 bits**, sequência (`123`, `abcd`, `9876`) **−10 bits**, ano (19xx/20xx) **−15 bits** |
| Bônus de passphrase | **+10 bits** para credenciais ≥ 16 caracteres sem nenhum alerta local |
| k-Anonymity | Envia só os **5 primeiros caracteres do SHA-1** ao HIBP, com `Add-Padding: true` |
| Bloqueio por vazamento | Se a senha vazou, a entropia efetiva vai a **0** e o cadastro é reprovado |
| Fail-open controlado | Se a API do HIBP estiver fora, a avaliação local continua e um aviso de auditoria é emitido |
| Contexto opcional | Penaliza nome de usuário, e-mail, empresa ou projeto informados |
| Gerador CSPRNG | `secrets` no Python e `crypto.getRandomValues` na web — **nunca** `random` |
| Gerador de passphrases | Wordlist + sufixo numérico opcional, separador e capitalização configuráveis |
| Gerador de senhas | Comprimento validado (≥ 4) e opção de remover caracteres ambíguos (`I`, `l`, `1`, `O`, `0`) |
| Quatro interfaces | CLI, Desktop **GTK4**, Desktop Tkinter (fallback) e Web — todas sobre o **mesmo núcleo Python** (a Web porta as regras para JavaScript) |
| Auditoria | Log com credencial mascarada e exportação JSON no desktop GTK4 |
| Multiplataforma | Linux (GTK4 nativo), Windows (MSYS2/GTK4 ou Tkinter) e macOS (Homebrew/GTK4 ou Tkinter) |
| Zero dependências no núcleo | Só biblioteca padrão do Python 3.10+; GTK4 é opcional |

---

## 🖥️ Interface GTK4 (Linux, Windows e macOS)

O app desktop agora usa **GTK4 + PyGObject** por padrão (`gtk_app.py`). Ele foi feito com GTK4 puro (sem exigir Libadwaita) e usa barra de título nativa do sistema, então funciona no Linux, no Windows (MSYS2/GTK4) e no macOS (Homebrew/GTK4). Se o PyGObject/GTK4 não existir, `desktop_app.py` abre automaticamente a interface Tkinter (`tk_app.py`).

```bash
python gtk_app.py          # abre direto a interface GTK4
python desktop_app.py      # tenta GTK4; cai para Tkinter se necessário
IAM_UI=tk python desktop_app.py   # força o fallback Tkinter
```

**O que tem na janela GTK4:**

- campo de credencial com mostrar/ocultar, copiar e avaliação ao vivo (*debounce* de 300 ms);
- campo de contexto opcional (usuário, e-mail, empresa) com penalização automática;
- quatro cards: entropia efetiva/teórica, vazamentos (HIBP), usuário comum e PAM;
- medidor colorido 0–100 com o nível de conformidade;
- lista de alertas e lista de recomendações;
- gerador integrado: senha aleatória (comprimento, evitar ambíguos) ou passphrase (palavras, sufixo numérico opcional);
- painel de log mascarado com exportação JSON (`~/iam_auditoria_AAAAMMDD-HHMMSS.json`);
- consulta ao HIBP em segundo plano (a janela não congela) e falha da API tratada como fail-open.

### Instalação do GTK4 por sistema

**Linux (Debian/Ubuntu):**
```bash
sudo apt install python3-gi gir1.2-gtk-4.0
```
**Fedora:** `sudo dnf install python3-gobject gtk4`
**Arch/Manjaro:** `sudo pacman -S python-gobject gtk4`

**Windows:** a forma mais estável é o **MSYS2** (terminal UCRT64):
```bash
pacman -S mingw-w64-ucrt-x86_64-python \
          mingw-w64-ucrt-x86_64-python-gobject \
          mingw-w64-ucrt-x86_64-gtk4
```
Depois rode `python gtk_app.py` no MSYS2 UCRT64. Se não quiser instalar GTK4, `python desktop_app.py` usa o Tkinter que já vem no Python oficial do Windows.

**macOS (Homebrew):**
```bash
brew install python gtk4 gobject-introspection pygobject3
# ou, se preferir instalar o PyGObject via pip:
brew install gtk4 gobject-introspection
pip install PyGObject
python gtk_app.py
```
Se o GTK4 não estiver disponível no seu macOS, `python desktop_app.py` cai para o Tkinter (é necessário ter o Tk instalado com o Python do Homebrew: `brew install python-tk`).

> Requisitos de GTK4: 4.6 ou superior (recomendado 4.12+). O código evita APIs exclusivas do Linux e usa clipboard e CSS de forma compatível com os três sistemas.

---

## 🏗️ Arquitetura

```mermaid
flowchart TB
    subgraph Core["📦 iam_validator — núcleo único"]
        CONST[constantes.py<br/>limiares, termos, wordlist, leet]
        MODELO[modelos.py<br/>ResultadoEntropia]
        HIBP[hibp.py<br/>k-Anonymity via urllib]
        VAL[validador.py<br/>regras de entropia, contexto e recomendações]
        GEN[gerador.py<br/>CSPRNG]
        CONST --> VAL
        CONST --> GEN
        MODELO --> VAL
        HIBP --> VAL
    end

    VAL --> CLI["💻 cli.py / __main__.py<br/>linha de comando"]
    GEN --> CLI
    VAL --> GTK["🖥️ gtk_app.py<br/>GTK4 + PyGObject"]
    GEN --> GTK
    VAL --> TK["🪟 tk_app.py<br/>Tkinter (fallback)"]
    GEN --> TK
    GTK --> LAUNCH["desktop_app.py<br/>escolhe GTK4 ou Tkinter"]
    TK --> LAUNCH
    VAL -.->|"regras portadas para JS"| WEB["🌐 web/index.html<br/>Web Crypto API"]
```

Os limiares e as regras ficam em `iam_validator/constantes.py` e `iam_validator/validador.py`; CLI, GTK4 e Tkinter importam esse núcleo diretamente.

---

## 📁 Estrutura de pastas

```text
IAM/
├── iam_validator/            # núcleo compartilhado
│   ├── __init__.py           # API pública e versão
│   ├── __main__.py           # CLI (python -m iam_validator)
│   ├── constantes.py         # limiares, termos, leet, wordlist, símbolos
│   ├── modelos.py            # dataclass ResultadoEntropia (+ pontuação, recomendações, HIBP)
│   ├── hibp.py               # cliente k-Anonymity (urllib)
│   ├── validador.py          # ValidadorEntropiaIAM
│   └── gerador.py            # GeradorCredenciaisIAM
├── cli.py                    # atalho da CLI
├── gtk_app.py                # interface GTK4 (principal)
├── desktop_app.py            # launcher: GTK4 com fallback Tkinter
├── tk_app.py                 # interface Tkinter (fallback)
├── python.png                # logo usado no desktop Tkinter
├── web/
│   ├── index.html            # interface web (arquivo único)
│   └── python.png
├── tests/
│   ├── test_validador.py     # testes originais
│   └── test_melhorias.py     # testes de leet, sequência, contexto, HIBP, CLI e GTK
├── packaging/
│   └── org.tnscloss.IAMValidator.desktop
├── .github/workflows/ci.yml  # CI em Ubuntu, Windows e macOS + GTK4 no Linux
├── pyproject.toml            # empacotamento e comandos iam-validator / iam-gui
├── requirements-gtk.txt
├── requirements.txt
├── LICENSE
└── README.md
```

---

## ⚙️ Requisitos e instalação

- **Python 3.10 ou superior**
- Núcleo e CLI usam só a biblioteca padrão.
- GTK4 é opcional: Python + PyGObject + GTK4 (veja acima). Sem ele, o desktop usa Tkinter.
- Para a API do HIBP é necessária internet — o projeto funciona sem ela (fail-open).

```bash
git clone https://github.com/TNSCloss/IAM.git
cd IAM
python -m unittest discover -s tests -v
```

Instalação opcional como pacote (cria os comandos `iam-validator`, `iam-gui`, `iam-validator-gtk` e `iam-validator-tk`):

```bash
pip install .
# com GTK4:
pip install ".[gtk]"
```

Atalho no menu do Linux: copie `packaging/org.tnscloss.IAMValidator.desktop` para `~/.local/share/applications/` (depois de instalar o pacote, para o comando `iam-gui` existir).

Saída esperada dos testes: **25 testes passando** (`OK`).

---

## 🚀 Como usar

### CLI

```bash
python cli.py "K#9mPx!2vQ@zL$7nR8*wQ4%b"
```

**Parâmetros novos e existentes:**

| Parâmetro | Descrição |
|---|---|
| `senha` | Credencial a avaliar (posicional, opcional; sem ela pede interativamente com entrada oculta) |
| `-g N`, `--gerar-senha N` | Gera senha aleatória de N caracteres (N ≥ 4) |
| `-p N`, `--gerar-passphrase N` | Gera passphrase com N palavras |
| `--sem-numero` | Não adiciona sufixo de 2 dígitos na passphrase |
| `--evitar-ambiguos` | Remove `I`, `l`, `1`, `O`, `0` da senha gerada |
| `--contexto TERMO` | Penaliza nome/e-mail/empresa que apareça na senha (pode repetir) |
| `--timeout SEG` | Timeout da consulta HIBP (padrão 3 s) |
| `--min-usuario BITS` | Limiar de usuário comum (padrão 80) |
| `--min-pam BITS` | Limiar de conta privilegiada (padrão 128) |
| `--no-hibp` | Não consulta a API externa (avaliação 100% local) |
| `--ocultar` | Não exibe a credencial no relatório |
| `--falhar-reprovada` | Retorna código de saída 2 se a senha não for aprovada para usuário comum |
| `--json` | Saída em JSON (inclui `pontuacao`, `recomendacoes` e `verificacao_hibp`) |
| `--versao`, `--version` | Mostra a versão e sai |
| `-h`, `--help` | Ajuda |

Exemplos:

```bash
python cli.py "MinhaSenha@2026"
python cli.py "P@ssw0rd123!" --no-hibp
python cli.py "Acmezen#9xK2mQ" --contexto acmezen --no-hibp
python cli.py -g 22 --evitar-ambiguos
python cli.py -p 5 --sem-numero
python cli.py "P@ssw0rd123!" --no-hibp --json --falhar-reprovada
python -m iam_validator "Mudar@2026" --ocultar
```

**Novos campos no JSON:** `pontuacao` (0–100), `verificacao_hibp` (`nao_consultada`, `ok`, `erro`, `vazada`) e `recomendacoes` (lista de sugestões). Os campos originais continuam iguais.

### Desktop GTK4

```bash
python gtk_app.py
```

Veja a seção [Interface GTK4](#%EF%B8%8F-interface-gtk4-linux-windows-e-macos) para recursos e instalação por sistema.

### Desktop Tkinter (fallback)

```bash
python tk_app.py
# ou forçar pelo launcher:
IAM_UI=tk python desktop_app.py
```

Continua com o visual escuro original, cards 2×2, menu de geradores/presets e log com timestamp. É a opção para Windows/macOS sem PyGObject ou para quem prefere não instalar GTK4.

### Web (navegador)

Abra `web/index.html` no navegador. É um arquivo único, sem build e sem servidor, com a mesma avaliação local e consulta HIBP em segundo plano.

---

## 🧮 Como a conta é feita (exemplo passo a passo)

`Mudar@2026` com `--no-hibp`:

| Etapa | Cálculo | Resultado |
|---|---|---|
| 1. Comprimento `L` | 10 caracteres | `L = 10` |
| 2. Pool `R` | minúsculas + maiúsculas + dígitos + símbolos | `R = 95` |
| 3. Entropia teórica | `10 × log₂(95)` | **65,70 bits** |
| 4. Penalidade: termo previsível | `mudar` está na lista → −25 | 40,70 |
| 5. Penalidade: ano | `2026` casa com `20\d{2}` → −15 | **25,70 bits** |
| 6. Bônus de passphrase | `L < 16` → não se aplica | 25,70 |
| 7. Classificação | `25,70 < 32` | **CRÍTICO (Rejeitada)** |

`P@ssw0rd123!` com `--no-hibp` (melhoria de 2026):

| Etapa | Cálculo | Resultado |
|---|---|---|
| Entropia teórica | `12 × log₂(95)` | 78,84 bits |
| Leetspeak normalizado | `P@ssw0rd` → `password` → −25 | 53,84 |
| Sequência numérica | `123` → −10 | **43,84 bits** |
| Classificação | `32 ≤ 43,84 < 60` | **FRACO (Reprovada)** |

`cavalo bateria prego correto janela`:

| Etapa | Cálculo | Resultado |
|---|---|---|
| Pool | minúsculas (26) + espaço (1) | `R = 27` |
| Teórica | `35 × log₂(27)` | **166,42 bits** |
| Bônus passphrase | `35 ≥ 16` e sem alertas → +10 | **176,42 bits** |
| Classificação | `≥ 128` | **MUITO FORTE (PAM/Crítico)** |

> ℹ️ A entropia efetiva pode ser maior que a teórica porque o bônus de passphrase é somado depois. Não é um erro.

---

## 📊 Critérios de decisão

| Nível | Entropia efetiva | Interpretação |
|---|---|---|
| 🔴 CRÍTICO (Rejeitada) | < 32 bits **ou vazada** | Bloquear cadastro |
| 🟠 FRACO | 32 – 59 bits | Bloquear cadastro |
| 🟡 MÉDIO | 60 – 79 bits | Insuficiente para uso corporativo |
| 🟢 FORTE | 80 – 127 bits | Conformidade padrão |
| 🔵 MUITO FORTE | ≥ 128 bits | Conformidade PAM / contas críticas |

Limiares de aprovação (ajustáveis por CLI ou parâmetro no núcleo):

- Usuário comum: **≥ 80 bits** (`MIN_BITS_USUARIO`)
- Conta privilegiada / PAM: **≥ 128 bits** (`MIN_BITS_PRIVILEGIADO`)

Se a credencial apareceu em vazamento, a entropia efetiva é **anulada (0.0)**, a pontuação vai a 0 e ambos os campos de aprovação viram `false`.

**Pontuação:** 0 a 100, proporcional à entropia efetiva em relação ao limiar PAM (128 bits por padrão); vazamento zera.

---

## 🔐 Segurança e privacidade

- **Nenhuma senha é transmitida ao HIBP.** Apenas os 5 primeiros caracteres do SHA-1, com `Add-Padding: true`.
- A comparação dos sufixos é local, em memória.
- Falha da API = **fail-open controlado**: não bloqueia, mas registra aviso para auditoria.
- Gerador usa `secrets` / `crypto.getRandomValues`, nunca `random`; valida comprimento e classes.
- Log do GTK4 mascara a credencial (2 primeiros e 2 últimos caracteres; senhas curtas viram `*`). O relatório JSON exportado também usa a forma mascarada.
- O projeto não armazena credenciais em disco e não faz telemetria.
- A lista `TERMOS_PROIBIDOS` é uma amostra; em produção, integre um **Bloom filter**, a base **HIBP** e o dicionário corporativo.

---

## 🛠️ Solução de problemas / FAQ

**A CLI mostra `?` no lugar de acentos.** → A saída é forçada em UTF-8. Em terminais antigos, use `chcp 65001` no Windows ou o Windows Terminal.

**`python gtk_app.py` diz que GTK4/PyGObject não está disponível.** → Instale conforme a seção de instalação do seu sistema. No Linux, falta `python3-gi` ou `gir1.2-gtk-4.0`; no Windows, use MSYS2 UCRT64; no macOS, `brew install gtk4 pygobject3`. Como alternativa, `python desktop_app.py` cai para o Tkinter.

**O fallback Tkinter falha com `No module named tkinter` ou `libtk` ausente.** → No Linux, instale `python3-tk`; no macOS com Homebrew, `brew install python-tk`; no Windows, reinstale o Python oficial marcando *tcl/tk and IDLE*. Enquanto isso, use a CLI (`python -m iam_validator`).

**A janela GTK4 fecha ou não abre em um servidor sem tela.** → É preciso um display (X11, Wayland ou Xvfb). Em sessões remotas, use `xvfb-run -a python gtk_app.py` ou rode a CLI.

**Copiar no GTK4 não funciona em ambiente remoto.** → O clipboard usa o display atual; em sessões sem área de transferência, selecione o texto manualmente ou use a CLI.

**Todos os testes falham com `ModuleNotFoundError: iam_validator`.** → Rode da raiz do projeto: `cd IAM` e `python -m unittest discover -s tests -v`.

**O campo "Vazamentos" fica em "Consultando HIBP…".** → Após o timeout (3 s) o resultado local é mantido e o aviso aparece. Use `--no-hibp` na CLI para ignorar a consulta.

**Por que `P@ssw0rd123!` não é bloqueado quando uso `--no-hibp`?** → Agora ele é detectado localmente por leetspeak + sequência (`FRACO`, 43,84 bits), mas o bloqueio definitivo por vazamento depende do HIBP.

**Posso usar em produção?** → O núcleo é uma base adequada, mas substitua a lista de termos e a wordlist por bases corporativas robustas antes de uso crítico.

---

## 🗺️ Roadmap

- [x] Interface desktop GTK4 com fallback Tkinter para Linux, Windows e macOS
- [x] Detecção de leetspeak (`P@ssw0rd`), sequências, blocos repetidos e contexto pessoal
- [x] Pontuação 0–100 e recomendações acionáveis no resultado
- [x] Exportação JSON de auditoria no desktop GTK4
- [x] CI com GitHub Actions em Ubuntu, Windows e macOS + smoke GTK4 no Linux
- [x] Empacotamento via `pyproject.toml` e arquivo `.desktop`
- [x] Testes de CLI, HIBP mockado, gerador e utilitários GTK (25 testes)
- [ ] API REST com FastAPI reaproveitando o mesmo núcleo
- [ ] Wordlist ampliada e entropia Diceware por palavra
- [ ] Cache local / base corporativa de senhas proibidas
- [ ] Empacotamento `.exe` e `.app` com PyInstaller/Briefcase
- [ ] Testes de propriedade para o gerador (unicidade, classes presentes)

---

## 🤝 Contribuindo

1. Faça um fork e crie uma branch: `git checkout -b feature/minha-melhoria`.
2. Para alterar uma regra de negócio, edite `iam_validator/validador.py` e/ou `iam_validator/constantes.py`.
3. Se a mudança também valer para a Web, replique no `<script>` de `web/index.html`.
4. Rode os testes:

```bash
python -m unittest discover -s tests -v
```

5. Abra um pull request descrevendo o impacto nos limiares e nos testes.

Ao adicionar uma penalização, inclua também um teste em `tests/test_melhorias.py`.

---

## 📄 Licença

Distribuído sob a licença MIT. Veja [`LICENSE`](LICENSE).
