"""Interface gráfica (Tkinter) do validador/gerador IAM.

Layout inspirado no mockup: barra de título estilo macOS, cards 2x2 com
ícones, campo de passphrase, barra de força e painel de log com timestamp.

Uso: python desktop_app.py
"""

import datetime
import math
import threading
import tkinter as tk
from pathlib import Path

from iam_validator import GeradorCredenciaisIAM, ValidadorEntropiaIAM
from iam_validator.modelos import ResultadoEntropia

# Paleta
BG = "#0e1720"
BARRA = "#2b3036"
CARD = "#15202b"
BORDA = "#2b3b4c"
CAMPO = "#0b1420"
TEXTO = "#f8fafc"
MUTED = "#94a3b8"
VERDE = "#22c55e"
VERMELHO = "#ef4444"
AMARELO = "#f59e0b"
AZUL = "#3b82f6"

# Por segurança, a credencial é mascarada no log. Mude para False se quiser
# reproduzir o mockup com o texto completo (não recomendado em produção).
MASCARA_LOG = True


def _retangulo_arredondado(canvas, x1, y1, x2, y2, raio=9, **kwargs):
    """Desenha um retângulo com cantos arredondados via polígono suave."""
    pontos = [
        x1 + raio, y1, x2 - raio, y1,
        x2, y1, x2, y1 + raio,
        x2, y2 - raio, x2, y2,
        x2 - raio, y2, x1 + raio, y2,
        x1, y2, x1, y2 - raio,
        x1, y1 + raio, x1, y1,
    ]
    return canvas.create_polygon(pontos, smooth=True, **kwargs)


def _criar_icone(parent, tipo, cor):
    """Ícones vetoriais simples, desenhados em um Canvas pequeno."""
    icone = tk.Canvas(parent, width=26, height=26, bg=CARD, highlightthickness=0)

    if tipo == "entropia":
        icone.create_line(5, 5, 21, 21, fill=cor, width=2, arrow=tk.BOTH)
        icone.create_line(21, 5, 5, 21, fill=cor, width=2, arrow=tk.BOTH)

    elif tipo == "alerta":
        icone.create_polygon(13, 4, 23, 21, 3, 21, outline=cor, fill="", width=2)
        icone.create_line(13, 10, 13, 15, fill=cor, width=2)
        icone.create_oval(12, 17, 14, 19, fill=cor)

    elif tipo in ("usuario", "pam"):
        icone.create_oval(10, 4, 16, 10, outline=cor, width=2)
        icone.create_arc(4, 10, 22, 24, start=180, extent=180,
                         style="arc", outline=cor, width=2)
        if tipo == "pam":
            icone.create_oval(17, 16, 23, 22, outline=cor, width=2)
            for angulo in range(0, 360, 60):
                rad = math.radians(angulo)
                x1 = 20 + 4 * math.cos(rad)
                y1 = 19 + 4 * math.sin(rad)
                x2 = 20 + 6 * math.cos(rad)
                y2 = 19 + 6 * math.sin(rad)
                icone.create_line(x1, y1, x2, y2, fill=cor, width=1)

    return icone


class AppValidadorIAM(tk.Tk):
    def __init__(self):
        super().__init__()
        self.overrideredirect(True)
        self.configure(bg=BG)
        self.geometry("660x540")
        self._centralizar()

        self._debounce_id = None
        self._requisicao_id = 0
        self._senha_oculta = False
        self._maximizada = False
        self._x_arraste = 0
        self._y_arraste = 0

        self._construir_menu()
        self._construir_interface()
        self._avaliar_agora()

    # ---------------------------------------------------------------- janela

    def _centralizar(self):
        self.update_idletasks()
        largura, altura = 660, 540
        x = (self.winfo_screenwidth() - largura) // 2
        y = (self.winfo_screenheight() - altura) // 2
        self.geometry(f"{largura}x{altura}+{x}+{y}")

    def _iniciar_arraste(self, event):
        self._x_arraste = event.x
        self._y_arraste = event.y

    def _arrastar(self, event):
        x = self.winfo_pointerx() - self._x_arraste
        y = self.winfo_pointery() - self._y_arraste
        self.geometry(f"+{x}+{y}")

    def _alternar_maximize(self):
        if self._maximizada:
            self._centralizar()
        else:
            self.geometry(f"{self.winfo_screenwidth()}x{self.winfo_screenheight()}+0+0")
        self._maximizada = not self._maximizada

    # ------------------------------------------------------------------ cards

    def _cartao(self, parent, altura):
        """Cria um card com fundo arredondado e devolve (canvas, conteúdo)."""
        canvas = tk.Canvas(parent, bg=BG, highlightthickness=0, bd=0, height=altura)
        conteudo = tk.Frame(canvas, bg=CARD)

        def redesenhar(_evento=None):
            largura = canvas.winfo_width()
            altura_real = canvas.winfo_height()
            if largura < 10 or altura_real < 10:
                return
            canvas.delete("all")
            _retangulo_arredondado(
                canvas, 1, 1, largura - 2, altura_real - 2,
                raio=9, fill=CARD, outline=BORDA, width=1,
            )
            canvas.create_window(
                largura // 2, altura_real // 2, window=conteudo,
                width=largura - 10, height=altura_real - 10,
            )

        canvas.bind("<Configure>", redesenhar)
        return canvas, conteudo

    def _metrica(self, parent, linha, coluna, titulo, tipo, cor, valor_inicial):
        canvas, conteudo = self._cartao(parent, altura=62)
        padx = (0, 5) if coluna == 0 else (5, 0)
        canvas.grid(row=linha, column=coluna, sticky="ew", padx=padx, pady=4)

        icone = _criar_icone(conteudo, tipo, cor)
        icone.pack(side="left", padx=(1, 9))

        textos = tk.Frame(conteudo, bg=CARD)
        textos.pack(side="left", fill="both", expand=True)

        tk.Label(textos, text=titulo, font=("Segoe UI", 9),
                 bg=CARD, fg=MUTED, anchor="w").pack(anchor="w")
        valor = tk.Label(textos, text=valor_inicial, font=("Segoe UI", 11, "bold"),
                         bg=CARD, fg=TEXTO, anchor="w")
        valor.pack(anchor="w", pady=(3, 0))
        return valor

    # ------------------------------------------------------------------ menu

    def _construir_menu(self):
        self.menu = tk.Menu(self, tearoff=0, bg=CARD, fg=TEXTO,
                            activebackground=BORDA, activeforeground=TEXTO,
                            font=("Segoe UI", 9))

        self.menu.add_command(
            label="Gerar senha PAM (22 chars)",
            command=lambda: self._definir_senha(GeradorCredenciaisIAM.gerar_senha_aleatoria(22)),
        )
        self.menu.add_command(
            label="Gerar passphrase PAM (5 palavras)",
            command=lambda: self._definir_senha(GeradorCredenciaisIAM.gerar_passphrase(5)),
        )
        self.menu.add_command(
            label="Gerar passphrase Corp (4 palavras)",
            command=lambda: self._definir_senha(GeradorCredenciaisIAM.gerar_passphrase(4)),
        )
        self.menu.add_separator()
        self.menu.add_command(label="Preset: P@ssw0rd123!",
                              command=lambda: self._definir_senha("P@ssw0rd123!"))
        self.menu.add_command(label="Preset: Mudar@2026",
                              command=lambda: self._definir_senha("Mudar@2026"))
        self.menu.add_command(label="Preset: passphrase clássica",
                              command=lambda: self._definir_senha("cavalo bateria prego correto janela"))
        self.menu.add_command(label="Preset: senha PAM fixa",
                              command=lambda: self._definir_senha("K#9mPx!2vQ@zL$7nR8*wQ4%b"))
        self.menu.add_separator()
        self.menu.add_command(label="Mostrar / Ocultar credencial",
                              command=self._alternar_visibilidade)
        self.menu.add_command(label="Copiar credencial", command=self._copiar_senha)
        self.menu.add_command(label="Limpar log", command=self._limpar_log)

    def _abrir_menu(self):
        self.menu.tk_popup(self.winfo_pointerx(), self.winfo_pointery())

    # ------------------------------------------------------------- interface

    def _construir_interface(self):
        # Barra de título personalizada (estilo macOS)
        barra = tk.Frame(self, bg=BARRA, height=30)
        barra.pack(fill="x")
        barra.pack_propagate(False)
        barra.bind("<ButtonPress-1>", self._iniciar_arraste)
        barra.bind("<B1-Motion>", self._arrastar)

        pontos = tk.Canvas(barra, width=64, height=30, bg=BARRA, highlightthickness=0)
        pontos.pack(side="left", padx=(10, 0))
        for x, cor, acao in (
            (12, "#ff5f57", self.destroy),
            (32, "#febc2e", self.iconify),
            (52, "#28c840", self._alternar_maximize),
        ):
            oval = pontos.create_oval(x - 5, 10, x + 5, 20, fill=cor, outline="")
            pontos.tag_bind(oval, "<Button-1>", lambda _e, a=acao: a())

        tk.Label(
            barra, text="Validador & Gerador IAM (ISO 27001 / NIST SP 800-63B)",
            font=("Segoe UI", 9), bg=BARRA, fg="#cbd5e1",
        ).place(relx=0.5, rely=0.5, anchor="center")

        conteudo = tk.Frame(self, bg=BG, padx=16, pady=12)
        conteudo.pack(fill="both", expand=True)

        # Cabeçalho
        cabecalho = tk.Frame(conteudo, bg=BG)
        cabecalho.pack(fill="x", pady=(0, 10))
        # Mantém a referência para o PhotoImage não ser coletado pelo GC
        self._logo_img = tk.PhotoImage(
            file=str(Path(__file__).parent / "python.png")
        ).subsample(16)
        tk.Label(cabecalho, image=self._logo_img, bg=BG).pack(side="left", padx=(0, 6))
        tk.Label(cabecalho, text="Validador & Gerador IAM",
                 font=("Segoe UI", 14, "bold"), bg=BG, fg=TEXTO).pack(side="left")
        tk.Button(cabecalho, text="⋮", command=self._abrir_menu,
                  font=("Segoe UI", 14), bg=BG, fg=MUTED, relief="flat",
                  bd=0, padx=8, cursor="hand2").pack(side="right")

        # Grid 2x2 de métricas
        grade = tk.Frame(conteudo, bg=BG)
        grade.pack(fill="x")
        grade.columnconfigure(0, weight=1, uniform="col")
        grade.columnconfigure(1, weight=1, uniform="col")

        self.lbl_entropia = self._metrica(
            grade, 0, 0, "Entropia Efetiva / Teórica:", "entropia", AZUL,
            "0.0 bits / 0.0 bits",
        )
        self.lbl_vazamento = self._metrica(
            grade, 0, 1, "Vazamentos (HIBP):", "alerta", VERMELHO,
            "Nenhum (0)",
        )
        self.lbl_comum = self._metrica(
            grade, 1, 0, "Conta Usuário Comum:", "usuario", VERDE,
            "Aguardando...",
        )
        self.lbl_pam = self._metrica(
            grade, 1, 1, "Conta Privilegiada / PAM:", "pam", AMARELO,
            "Aguardando...",
        )

        # Campo da credencial
        cartao_entrada, area_entrada = self._cartao(conteudo, altura=86)
        cartao_entrada.pack(fill="x", pady=(8, 0))
        tk.Label(area_entrada, text="Nome da Passphrase:",
                 font=("Segoe UI", 9), bg=CARD, fg=MUTED).pack(anchor="w")

        self.var_senha = tk.StringVar()
        self.var_senha.set("cavalo-bateria-prego-correto-janela-54")
        self.var_senha.trace_add("write", self._on_digitar)
        self.entry_senha = tk.Entry(
            area_entrada, textvariable=self.var_senha,
            font=("Consolas", 11), bg=CAMPO, fg=TEXTO,
            insertbackground=TEXTO, relief="flat", bd=0,
            highlightbackground=AZUL, highlightcolor=AZUL, highlightthickness=2,
        )
        self.entry_senha.pack(fill="x", ipady=5, pady=(5, 0))
        self.entry_senha.focus_set()

        # Barra de força
        cartao_barra, area_barra = self._cartao(conteudo, altura=58)
        cartao_barra.pack(fill="x", pady=(8, 0))
        tk.Label(area_barra, text="Medidor de Força da Senha:",
                 font=("Segoe UI", 9), bg=CARD, fg=MUTED).pack(anchor="w")

        self.canvas_barra = tk.Canvas(
            area_barra, height=18, bg=CARD, highlightthickness=0, bd=0
        )
        self.canvas_barra.pack(fill="x", pady=(5, 0))
        self.canvas_barra.bind("<Configure>", lambda _e: self._atualizar_barra())
        self._texto_barra = ""
        self._cor_barra = VERMELHO
        self._valor_barra = 0.0

        # Log com timestamp
        cartao_log, area_log = self._cartao(conteudo, altura=112)
        cartao_log.pack(fill="x", pady=(8, 0))

        cabecalho_log = tk.Frame(area_log, bg=CARD)
        cabecalho_log.pack(fill="x", pady=(2, 4))
        icone_log = _criar_icone(cabecalho_log, "alerta", AMARELO)
        icone_log.configure(width=20, height=20)
        icone_log.pack(side="left", padx=(0, 4))
        tk.Label(cabecalho_log, text="Alert Logs", font=("Segoe UI", 9, "bold"),
                 bg=CARD, fg=MUTED).pack(side="left")

        self.txt_log = tk.Text(
            area_log, height=4, font=("Consolas", 8), bg=CAMPO, fg="#cbd5e1",
            relief="flat", bd=0, wrap="none", padx=6, pady=4,
        )
        self.txt_log.pack(fill="both", expand=True)
        self.txt_log.config(state="disabled")

    # -------------------------------------------------------------- interface

    def _alternar_visibilidade(self):
        self._senha_oculta = not self._senha_oculta
        self.entry_senha.config(show="*" if self._senha_oculta else "")

    def _copiar_senha(self):
        senha = self.var_senha.get()
        if not senha:
            return
        self.clipboard_clear()
        self.clipboard_append(senha)

    def _definir_senha(self, texto: str):
        self.var_senha.set(texto)

    def _mascara(self, senha: str) -> str:
        if not MASCARA_LOG or len(senha) <= 8:
            return senha
        return f"{senha[:8]}…{senha[-3:]}"

    def _registrar_log(self, mensagem: str):
        hora = datetime.datetime.now().strftime("%Y/%m/%d %H:%M:%S")
        self.txt_log.config(state="normal")
        self.txt_log.insert("end", f"{hora} - {mensagem}\n")
        self.txt_log.see("end")
        self.txt_log.config(state="disabled")

    def _limpar_log(self):
        self.txt_log.config(state="normal")
        self.txt_log.delete("1.0", "end")
        self.txt_log.config(state="disabled")

    # -------------------------------------------------------------- avaliação

    def _on_digitar(self, *_):
        if self._debounce_id:
            self.after_cancel(self._debounce_id)
        self._debounce_id = self.after(300, self._avaliar_agora)

    def _avaliar_agora(self):
        senha = self.var_senha.get()
        self._requisicao_id += 1
        req_atual = self._requisicao_id

        if not senha:
            res = ValidadorEntropiaIAM.avaliar_credencial("", checar_vazamento=False)
            self._atualizar_ui(res)
            return

        self._registrar_log(self._mascara(senha))

        # Avaliação local imediata enquanto a API é consultada em segundo plano
        res_local = ValidadorEntropiaIAM.avaliar_credencial(senha, checar_vazamento=False)
        self._atualizar_ui(res_local, consultando=True)

        def tarefa_hibp():
            res_completo = ValidadorEntropiaIAM.avaliar_credencial(
                senha, checar_vazamento=True
            )
            self.after(0, lambda: self._aplicar_se_atual(req_atual, res_completo))

        threading.Thread(target=tarefa_hibp, daemon=True).start()

    def _aplicar_se_atual(self, req_id: int, res: ResultadoEntropia):
        if req_id != self._requisicao_id:
            return
        self._atualizar_ui(res, consultando=False)
        self._registrar_log(
            f"Avaliação: {res.nivel_conformidade} "
            f"({res.entropia_efetiva_bits} bits efetivos)"
        )

    def _atualizar_barra(self):
        canvas = self.canvas_barra
        canvas.delete("all")
        largura = canvas.winfo_width()
        if largura < 10:
            return

        altura = 18
        _retangulo_arredondado(canvas, 0, 0, largura, altura, raio=9, fill="#1e293b")

        proporcao = min(self._valor_barra / 140.0, 1.0)
        if proporcao > 0:
            preenchimento = max(int(largura * proporcao), altura)
            _retangulo_arredondado(
                canvas, 0, 0, preenchimento, altura, raio=9, fill=self._cor_barra
            )

        cor_texto = "#052e16" if self._valor_barra >= 60 else "#ffffff"
        canvas.create_text(
            largura // 2, altura // 2, text=self._texto_barra,
            fill=cor_texto, font=("Segoe UI", 8, "bold"),
        )

    def _atualizar_ui(self, res: ResultadoEntropia, consultando: bool = False):
        self.lbl_entropia.config(
            text=f"{res.entropia_efetiva_bits} bits / {res.entropia_teorica_bits} bits"
        )

        if consultando:
            self.lbl_vazamento.config(text="Consultando HIBP...", fg=AMARELO)
        elif res.ocorrencias_vazamento > 0:
            self.lbl_vazamento.config(
                text=f"{res.ocorrencias_vazamento:,} vazamentos!".replace(",", "."),
                fg=VERMELHO,
            )
        else:
            self.lbl_vazamento.config(text="Nenhum (0)", fg=TEXTO)

        self.lbl_comum.config(
            text="✓ Aprovada" if res.aprovada_usuario_comum else "✗ Reprovada",
            fg=VERDE if res.aprovada_usuario_comum else VERMELHO,
        )
        self.lbl_pam.config(
            text="✓ Aprovada" if res.aprovada_conta_privilegiada else "✗ Reprovada",
            fg=VERDE if res.aprovada_conta_privilegiada else VERMELHO,
        )

        if res.entropia_efetiva_bits >= 80:
            cor = VERDE
        elif res.entropia_efetiva_bits >= 60:
            cor = AMARELO
        else:
            cor = VERMELHO

        self._cor_barra = cor
        self._valor_barra = res.entropia_efetiva_bits
        self._texto_barra = res.nivel_conformidade
        self._atualizar_barra()


def main() -> int:
    app = AppValidadorIAM()
    app.mainloop()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
