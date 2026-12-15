# Posts para LinkedIn — Projeto IAM

LinkedIn não renderiza Markdown. Copie o texto abaixo **como está**, sem os
marcadores de código. Dica geral: link do repositório no **primeiro comentário**
e não no corpo do post.

---

## VERSÃO 1 — Narrativa (recomendada)

Você já viu uma senha como "P@ssw0rd123!" passar em uma política de "mínimo 8 caracteres, maiúscula, número e símbolo"?

Eu vi. E isso me incomodou.

A regra estava sendo cumprida à risca. Só que a credencial já tinha aparecido em milhares de vazamentos. O problema não era a senha ser "feia" — era a política medir a aparência em vez de medir a segurança real.

Resolvi transformar essa inquietação em um projeto.

O IAM é um validador e gerador de entropia de credenciais alinhado à ISO/IEC 27001:2022 e à NIST SP 800-63B. Em vez de contar símbolos, ele:

• calcula a entropia pelo alfabeto efetivamente usado;
• penaliza termos de dicionário, repetições e anos;
• consulta o Have I Been Pwned por k-anonymity — sem enviar a senha, apenas 5 caracteres do hash SHA-1;
• devolve uma decisão clara: aprovada para usuário comum (80 bits) ou para conta privilegiada (128 bits).

A parte que mais me orgulha não é o algoritmo. É a arquitetura: um único núcleo Python alimenta três interfaces — linha de comando, app desktop em Tkinter e uma página web que roda 100% no navegador. Mudei uma regra uma vez e as três interfaces acompanharam. Zero dependências externas, sete testes automatizados.

Lição que levo: conformidade não é preencher um checklist. É traduzir risco em decisão.

Qual é a política de senhas que vocês usam hoje — ainda baseada em complexidade, ou já medem entropia de verdade? 👇

#SegurançaDaInformação #IAM #ISO27001 #NIST #Python

---

## VERSÃO 2 — Curta e direta

"P@ssw0rd123!" passa na regra de complexidade clássica. E já vazou milhares de vezes.

Montei um projeto para medir a força real das credenciais: entropia, penalidades da NIST SP 800-63B, verificação de vazamentos por k-anonymity e decisão de conformidade para usuários comuns e contas PAM.

Um núcleo Python, três interfaces (CLI, desktop e web), nenhuma dependência externa e 7 testes passando.

Código no primeiro comentário.

Qual sua opinião: complexidade ou entropia?

#SegurançaDaInformação #Python #ISO27001 #Cibersegurança

---

## VERSÃO 3 — Técnica (para devs e times de GRC)

Compartilhando um projeto que desenvolvi sobre validação de credenciais.

Problema: políticas baseadas em complexidade aprovam senhas previamente vazadas. "P@ssw0rd123!" é o exemplo perfeito.

Solução: um núcleo Python que calcula E = L × log2(R), aplica penalizações previstas na NIST SP 800-63B (-25 bits para termos de dicionário, -12 para repetições, -15 para anos), consulta o HIBP via k-anonymity e classifica o resultado em cinco níveis, com limiares de 80 bits para usuário comum e 128 bits para PAM.

Decisões de engenharia que vale destacar:

• cliente HIBP em urllib, sem dependências — fail-open controlado se a API cair;
• geradores com secrets / crypto.getRandomValues, nunca random;
• CLI, Tkinter e Web reaproveitando as mesmas regras de negócio;
• saída JSON para integrar em pipelines de provisionamento;
• 7 testes unitários sem acesso à rede.

O repo está no primeiro comentário. Críticas e pull requests são bem-vindos.

#Python #EngenhariaDeSoftware #AppSec #GRC #OpenSource

---

## PRIMEIRO COMENTÁRIO (cole logo após publicar)

Código completo, README com arquitetura e exemplos de uso:
[COLOQUE A URL DO REPOSITÓRIO AQUI]

Se quiser testar rapidamente: python cli.py "P@ssw0rd123!" --no-hibp

---

## SUGESTÃO DE CARROSSEL (5 slides)

1. "P@ssw0rd123! passa na sua política de senhas. E já vazou  milhares de vezes." (fundo escuro, texto grande)
2. Tabela dos 5 níveis: CRÍTICO / FRACO / MÉDIO / FORTE / MUITO FORTE com os limiares em bits.
3. Diagrama simples: núcleo Python → CLI, Desktop, Web.
4. Print da saída real da CLI com a passphrase aprovada em 176,42 bits.
5. "Conformidade não é checklist. É traduzir risco em decisão." + "Link no comentário."

Legenda do carrossel: use a VERSÃO 1 e ajuste o último parágrafo para "Deslize para ver como funciona →".

---

## DICAS FINAIS

- Publique entre 8h e 10h ou 17h e 19h (horário do seu público).
- Responda os primeiros comentários em até 1 hora — isso ajuda muito no alcance.
- Marque 1 ou 2 pessoas que realmente entendem de segurança/GRC, sem exagerar.
- Evite "Tenho o prazer de anunciar". O gancho pelo problema funciona melhor.
- Se o link for do GitHub, coloque no primeiro comentário; links no corpo costumam reduzir alcance.
