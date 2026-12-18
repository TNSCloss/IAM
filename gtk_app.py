"""Interface gráfica GTK4 do validador e gerador IAM.

Roda em Linux, Windows e macOS onde GTK4 + PyGObject estejam disponíveis
(veja o README para instalação em cada sistema). Usa apenas GTK4 puro, sem
dependência obrigatória de Libadwaita, e mantém a avaliação local responsiva
enquanto o HIBP é consultado em segundo plano.

Uso: python gtk_app.py  (ou python desktop_app.py, que prefere GTK4)
"""

from __future__ import annotations

import datetime
import json
import sys
import threading
from pathlib import Path

try:
    import gi

    gi.require_version("Gtk", "4.0")
    gi.require_version("Gdk", "4.0")
    from gi.repository import Gdk, Gio, GLib, Gtk
except (ImportError, ValueError) as exc:  # pragma: no cover - depende do sistema
    _ERRO_IMPORT = exc

    def main(argv: list[str] | None = None) -> int:
        print(
            "GTK4/PyGObject não está disponível neste sistema "
            f"({_ERRO_IMPORT}).\n"
            "No Linux, instale 'python3-gi' e 'gir1.2-gtk-4.0' (ou equivalente).\n"
            "No Windows, use MSYS2 com 'mingw-w64-x86_64-python-gobject' e GTK4.\n"
            "No macOS, use Homebrew: 'brew install gtk4 pygobject3'.\n"
            "Alternativa sem GTK4: python desktop_app.py (fallback Tkinter).",
            file=sys.stderr,
        )
        return 1

else:
    _ERRO_IMPORT = None

    from iam_validator import (
        GeradorCredenciaisIAM,
        ResultadoEntropia,
        ValidadorEntropiaIAM,
        __version__,
    )
    from iam_validator.constantes import HIBP_TIMEOUT_PADRAO

    APP_ID = "org.tnscloss.IAMValidator"
    TITULO = "Validador & Gerador IAM"

    CSS = """
    window {
      background-color: #0e1720;
      color: #f8fafc;
      font-family: "Cantarell", "Segoe UI", "Helvetica Neue", Arial, sans-serif;
    }
    headerbar {
      background-color: #151f2b;
      border-bottom: 1px solid #2b3b4c;
      color: #f8fafc;
    }
    .conteudo { padding: 18px; }
    .titulo-secao { font-size: 13px; font-weight: 700; color: #93c5fd; }
    .subtitulo { color: #94a3b8; font-size: 12px; }
    .card {
      background-color: #15202b;
      border: 1px solid #2b3b4c;
      border-radius: 12px;
      padding: 14px;
    }
    .card-titulo { color: #94a3b8; font-size: 12px; }
    .card-valor { color: #f8fafc; font-size: 17px; font-weight: 700; }
    .card-valor-ok { color: #22c55e; }
    .card-valor-erro { color: #ef4444; }
    .card-valor-aviso { color: #f59e0b; }
    entry {
      background-color: #0b1420;
      color: #f8fafc;
      border: 1px solid #2b3b4c;
      border-radius: 8px;
      padding: 8px 10px;
      min-height: 22px;
    }
    entry:focus { border-color: #3b82f6; }
    button {
      border-radius: 8px;
      padding: 7px 12px;
      background-color: #1e2d3d;
      color: #f8fafc;
      border: 1px solid #2b3b4c;
    }
    button:hover { background-color: #263a4f; }
    button.sugestao { background-color: #1d4ed8; border-color: #2563eb; }
    button.sugestao:hover { background-color: #2563eb; }
    button.perigo { background-color: #3b1f24; border-color: #7f1d1d; }
    checkbutton { color: #cbd5e1; }
    combobox button { padding: 6px 10px; }
    spinbutton entry { padding: 5px 8px; }
    label.nivel {
      font-weight: 700;
      font-size: 14px;
      padding: 4px 10px;
      border-radius: 999px;
      background-color: #1e293b;
    }
    label.nivel-critico { color: #fca5a5; background-color: #3b1f24; }
    label.nivel-fraco { color: #fdba74; background-color: #3b2a18; }
    label.nivel-medio { color: #fde68a; background-color: #3a3218; }
    label.nivel-forte { color: #86efac; background-color: #143222; }
    label.nivel-muito-forte { color: #93c5fd; background-color: #172f4d; }
    progressbar > trough {
      background-color: #1e293b;
      border-radius: 999px;
      min-height: 14px;
    }
    progressbar > trough > progress {
      background-color: #3b82f6;
      border-radius: 999px;
    }
    progressbar.barra-critica > trough > progress { background-color: #ef4444; }
    progressbar.barra-fraca > trough > progress { background-color: #f97316; }
    progressbar.barra-media > trough > progress { background-color: #f59e0b; }
    progressbar.barra-forte > trough > progress { background-color: #22c55e; }
    progressbar.barra-muito-forte > trough > progress { background-color: #3b82f6; }
    textview, textview text {
      background-color: #0b1420;
      color: #cbd5e1;
      font-family: "JetBrains Mono", "Cascadia Mono", "Menlo", "DejaVu Sans Mono", monospace;
      font-size: 11px;
    }
    .lista-alertas { color: #e2e8f0; font-size: 12px; }
    .lista-recomendacoes { color: #bbf7d0; font-size: 12px; }
    scrolledwindow { border-radius: 8px; }
    """

    def mascarar_credencial(senha: str) -> str:
        """Mascara a credencial para logs e relatórios de auditoria."""
        if not senha:
            return "(vazia)"
        if len(senha) <= 6:
            return "*" * len(senha)
        return f"{senha[:2]}…{'*' * min(len(senha) - 4, 12)}…{senha[-2:]}"

    def classe_para_resultado(res: ResultadoEntropia, consultando: bool = False) -> str:
        """Retorna a classe CSS de cor para o nível atual."""
        if consultando and res.ocorrencias_vazamento == 0:
            return "media"
        if res.ocorrencias_vazamento > 0 or res.entropia_efetiva_bits < 32:
            return "critica"
        if res.entropia_efetiva_bits < 60:
            return "fraca"
        if res.entropia_efetiva_bits < 80:
            return "media"
        if res.entropia_efetiva_bits < 128:
            return "forte"
        return "muito-forte"

    def _markup_lista(itens: list[str], vazio: str) -> str:
        linhas = [f"• {GLib.markup_escape_text(item)}" for item in itens]
        if not linhas:
            linhas = [GLib.markup_escape_text(vazio)]
        return "\n".join(linhas)

    class JanelaIAM(Gtk.ApplicationWindow):
        """Janela principal da interface GTK4."""

        CLASSES_NIVEL = (
            "nivel-critico",
            "nivel-fraco",
            "nivel-medio",
            "nivel-forte",
            "nivel-muito-forte",
        )
        CLASSES_BARRA = (
            "barra-critica",
            "barra-fraca",
            "barra-media",
            "barra-forte",
            "barra-muito-forte",
        )

        def __init__(self, app: Gtk.Application) -> None:
            super().__init__(application=app)
            self.set_title(f"{TITULO} — ISO 27001 / NIST SP 800-63B")
            self.set_default_size(800, 680)
            self.set_size_request(360, 480)
            self._debounce_id: int | None = None
            self._requisicao_id = 0
            self._eventos: list[dict] = []
            self._linhas_log: list[str] = []
            self._ultimo_resultado: ResultadoEntropia | None = None
            self._construir_interface()
            self._carregar_exemplo()

        # -------------------------------------------------------------- layout

        def _criar_card(self, titulo: str, valor_inicial: str) -> tuple[Gtk.Box, Gtk.Label]:
            card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
            card.add_css_class("card")
            card.set_hexpand(True)
            rotulo = Gtk.Label(label=titulo, xalign=0.0)
            rotulo.add_css_class("card-titulo")
            valor = Gtk.Label(label=valor_inicial, xalign=0.0)
            valor.add_css_class("card-valor")
            valor.set_wrap(True)
            valor.set_selectable(True)
            card.append(rotulo)
            card.append(valor)
            return card, valor

        def _construir_interface(self) -> None:
            header = Gtk.HeaderBar()
            header.set_title_widget(
                Gtk.Label(label=f"{TITULO} · ISO 27001 / NIST SP 800-63B")
            )
            self.set_titlebar(header)

            raiz = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
            self.set_child(raiz)

            scrolled = Gtk.ScrolledWindow()
            scrolled.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
            scrolled.set_vexpand(True)
            raiz.append(scrolled)

            conteudo = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
            conteudo.add_css_class("conteudo")
            scrolled.set_child(conteudo)

            # Cabeçalho
            cabecalho = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            titulo = Gtk.Label(label="Validador & Gerador IAM", xalign=0.0)
            titulo.add_css_class("titulo-secao")
            cabecalho.append(titulo)
            self.label_versao = Gtk.Label(label=f"v{__version__}", xalign=1.0)
            self.label_versao.add_css_class("subtitulo")
            self.label_versao.set_hexpand(True)
            cabecalho.append(self.label_versao)
            conteudo.append(cabecalho)

            # Campo da credencial
            bloco_entrada = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
            bloco_entrada.add_css_class("card")
            rotulo_senha = Gtk.Label(label="Credencial", xalign=0.0)
            rotulo_senha.add_css_class("subtitulo")
            bloco_entrada.append(rotulo_senha)

            linha_senha = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            self.entry_senha = Gtk.Entry()
            self.entry_senha.set_placeholder_text("Digite ou cole uma credencial para avaliar…")
            self.entry_senha.set_hexpand(True)
            self.entry_senha.connect("changed", self._ao_digitar)
            linha_senha.append(self.entry_senha)

            self.btn_ver = Gtk.Button(label="Ocultar")
            self.btn_ver.connect("clicked", self._alternar_visibilidade)
            linha_senha.append(self.btn_ver)

            self.btn_copiar = Gtk.Button(label="Copiar")
            self.btn_copiar.connect("clicked", lambda *_: self._copiar_texto(self.entry_senha.get_text()))
            linha_senha.append(self.btn_copiar)
            bloco_entrada.append(linha_senha)

            rotulo_contexto = Gtk.Label(
                label="Contexto opcional (usuário, e-mail, empresa) — separado por vírgula",
                xalign=0.0,
            )
            rotulo_contexto.add_css_class("subtitulo")
            bloco_entrada.append(rotulo_contexto)
            self.entry_contexto = Gtk.Entry()
            self.entry_contexto.set_placeholder_text("ex.: joao, exemplo.com, MinhaEmpresa")
            self.entry_contexto.connect("changed", self._ao_digitar)
            bloco_entrada.append(self.entry_contexto)

            # Presets rápidos
            linha_atalhos = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            for rotulo, valor in (
                ("P@ssw0rd123!", "P@ssw0rd123!"),
                ("Mudar@2026", "Mudar@2026"),
                ("Passphrase forte", "cavalo bateria prego correto janela"),
                ("Senha PAM", "K#9mPx!2vQ@zL$7nR8*wQ4%b"),
            ):
                botao = Gtk.Button(label=rotulo)
                botao.connect("clicked", lambda _b, v=valor: self._definir_senha(v))
                linha_atalhos.append(botao)
            bloco_entrada.append(linha_atalhos)
            conteudo.append(bloco_entrada)

            # Cards 2x2
            grade = Gtk.Grid(column_spacing=12, row_spacing=12, column_homogeneous=True)
            card_entropia, self.lbl_entropia = self._criar_card(
                "Entropia efetiva / teórica", "0.00 bits / 0.00 bits"
            )
            card_vazamento, self.lbl_vazamento = self._criar_card(
                "Vazamentos (HIBP)", "Nenhum (0)"
            )
            card_comum, self.lbl_comum = self._criar_card(
                "Conta usuário comum", "Aguardando…"
            )
            card_pam, self.lbl_pam = self._criar_card(
                "Conta privilegiada / PAM", "Aguardando…"
            )
            grade.attach(card_entropia, 0, 0, 1, 1)
            grade.attach(card_vazamento, 1, 0, 1, 1)
            grade.attach(card_comum, 0, 1, 1, 1)
            grade.attach(card_pam, 1, 1, 1, 1)
            conteudo.append(grade)

            # Medidor de força
            bloco_forca = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
            bloco_forca.add_css_class("card")
            linha_nivel = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            rotulo_forca = Gtk.Label(label="Medidor de força", xalign=0.0)
            rotulo_forca.add_css_class("subtitulo")
            rotulo_forca.set_hexpand(True)
            linha_nivel.append(rotulo_forca)
            self.lbl_nivel = Gtk.Label(label="—")
            self.lbl_nivel.add_css_class("nivel")
            linha_nivel.append(self.lbl_nivel)
            bloco_forca.append(linha_nivel)

            self.barra = Gtk.ProgressBar()
            self.barra.set_show_text(True)
            self.barra.set_text("0/100")
            bloco_forca.append(self.barra)
            conteudo.append(bloco_forca)

            # Alertas e recomendações
            bloco_avisos = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
            bloco_avisos.add_css_class("card")
            rotulo_alertas = Gtk.Label(label="Alertas", xalign=0.0)
            rotulo_alertas.add_css_class("subtitulo")
            bloco_avisos.append(rotulo_alertas)
            self.lbl_alertas = Gtk.Label(label="Nenhum alerta.", xalign=0.0)
            self.lbl_alertas.add_css_class("lista-alertas")
            self.lbl_alertas.set_wrap(True)
            self.lbl_alertas.set_selectable(True)
            bloco_avisos.append(self.lbl_alertas)
            rotulo_recomendacoes = Gtk.Label(label="Recomendações", xalign=0.0)
            rotulo_recomendacoes.add_css_class("subtitulo")
            bloco_avisos.append(rotulo_recomendacoes)
            self.lbl_recomendacoes = Gtk.Label(label="—", xalign=0.0)
            self.lbl_recomendacoes.add_css_class("lista-recomendacoes")
            self.lbl_recomendacoes.set_wrap(True)
            self.lbl_recomendacoes.set_selectable(True)
            bloco_avisos.append(self.lbl_recomendacoes)
            conteudo.append(bloco_avisos)

            # Gerador
            bloco_gerador = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
            bloco_gerador.add_css_class("card")
            rotulo_gerador = Gtk.Label(label="Gerador seguro (CSPRNG)", xalign=0.0)
            rotulo_gerador.add_css_class("titulo-secao")
            bloco_gerador.append(rotulo_gerador)

            linha_gerador = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            self.modelo_tipo = Gtk.StringList.new(["Senha aleatória", "Passphrase"])
            self.combo_tipo = Gtk.DropDown(model=self.modelo_tipo)
            self.combo_tipo.set_selected(0)
            self.combo_tipo.connect("notify::selected", self._ao_mudar_tipo_gerador)
            linha_gerador.append(self.combo_tipo)

            self.lbl_quantidade = Gtk.Label(label="Comprimento")
            self.lbl_quantidade.add_css_class("subtitulo")
            linha_gerador.append(self.lbl_quantidade)

            ajuste = Gtk.Adjustment(value=22, lower=4, upper=128, step_increment=1, page_increment=5)
            self.spin_quantidade = Gtk.SpinButton(adjustment=ajuste, climb_rate=1, digits=0)
            self.spin_quantidade.set_numeric(True)
            linha_gerador.append(self.spin_quantidade)

            self.chk_ambiguos = Gtk.CheckButton(label="Evitar ambíguos")
            self.chk_ambiguos.set_active(False)
            linha_gerador.append(self.chk_ambiguos)

            self.chk_sufixo = Gtk.CheckButton(label="Sufixo numérico")
            self.chk_sufixo.set_active(True)
            self.chk_sufixo.set_sensitive(False)
            linha_gerador.append(self.chk_sufixo)

            btn_gerar = Gtk.Button(label="Gerar")
            btn_gerar.add_css_class("sugestao")
            btn_gerar.connect("clicked", self._gerar_credencial)
            linha_gerador.append(btn_gerar)
            bloco_gerador.append(linha_gerador)

            linha_gerada = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            self.entry_gerada = Gtk.Entry()
            self.entry_gerada.set_editable(False)
            self.entry_gerada.set_placeholder_text("A credencial gerada aparece aqui")
            self.entry_gerada.set_hexpand(True)
            linha_gerada.append(self.entry_gerada)
            btn_copiar_gerada = Gtk.Button(label="Copiar gerada")
            btn_copiar_gerada.connect(
                "clicked", lambda *_: self._copiar_texto(self.entry_gerada.get_text())
            )
            linha_gerada.append(btn_copiar_gerada)
            btn_usar = Gtk.Button(label="Usar e avaliar")
            btn_usar.connect("clicked", self._usar_gerada)
            linha_gerada.append(btn_usar)
            bloco_gerador.append(linha_gerada)
            conteudo.append(bloco_gerador)

            # Log / auditoria
            bloco_log = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
            bloco_log.add_css_class("card")
            cabecalho_log = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            rotulo_log = Gtk.Label(label="Log de auditoria (credencial mascarada)", xalign=0.0)
            rotulo_log.add_css_class("subtitulo")
            rotulo_log.set_hexpand(True)
            cabecalho_log.append(rotulo_log)
            btn_exportar = Gtk.Button(label="Exportar JSON")
            btn_exportar.connect("clicked", self._exportar_auditoria)
            cabecalho_log.append(btn_exportar)
            btn_limpar = Gtk.Button(label="Limpar log")
            btn_limpar.add_css_class("perigo")
            btn_limpar.connect("clicked", self._limpar_log)
            cabecalho_log.append(btn_limpar)
            bloco_log.append(cabecalho_log)

            scroll_log = Gtk.ScrolledWindow()
            scroll_log.set_min_content_height(110)
            scroll_log.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
            self.txt_log = Gtk.TextView()
            self.txt_log.set_editable(False)
            self.txt_log.set_cursor_visible(False)
            self.txt_log.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
            self.txt_log.set_monospace(True)
            scroll_log.set_child(self.txt_log)
            bloco_log.append(scroll_log)
            conteudo.append(bloco_log)

        # ------------------------------------------------------------- ações

        def _definir_senha(self, valor: str) -> None:
            self.entry_senha.set_text(valor)
            self.entry_senha.set_position(-1)
            self._cancelar_debounce()
            self._iniciar_avaliacao()

        def _alternar_visibilidade(self, *_args) -> None:
            visivel = self.entry_senha.get_visibility()
            self.entry_senha.set_visibility(not visivel)
            self.entry_senha.set_input_purpose(
                Gtk.InputPurpose.FREE_FORM if visivel else Gtk.InputPurpose.PASSWORD
            )
            self.btn_ver.set_label("Mostrar" if visivel else "Ocultar")

        def _copiar_texto(self, texto: str) -> None:
            if not texto:
                self._registrar_log("Nada para copiar: credencial vazia.")
                return
            try:
                display = Gdk.Display.get_default()
                if display is None:
                    raise RuntimeError("display indisponível")
                display.get_clipboard().set(texto)
                self._registrar_log("Credencial copiada para a área de transferência.")
            except Exception as exc:  # clipboard pode falhar em ambientes remotos
                self._registrar_log(f"Falha ao copiar: {type(exc).__name__}.")

        def _ao_mudar_tipo_gerador(self, *_args) -> None:
            tipo = "passphrase" if self.combo_tipo.get_selected() == 1 else "senha"
            if tipo == "passphrase":
                self.lbl_quantidade.set_label("Palavras")
                self.spin_quantidade.get_adjustment().set_lower(1)
                self.spin_quantidade.get_adjustment().set_upper(20)
                self.spin_quantidade.set_value(5)
                self.chk_ambiguos.set_sensitive(False)
                self.chk_sufixo.set_sensitive(True)
            else:
                self.lbl_quantidade.set_label("Comprimento")
                self.spin_quantidade.get_adjustment().set_lower(4)
                self.spin_quantidade.get_adjustment().set_upper(128)
                self.spin_quantidade.set_value(22)
                self.chk_ambiguos.set_sensitive(True)
                self.chk_sufixo.set_sensitive(False)

        def _gerar_credencial(self, *_args) -> None:
            tipo = "passphrase" if self.combo_tipo.get_selected() == 1 else "senha"
            valor = self.spin_quantidade.get_value_as_int()
            try:
                if tipo == "passphrase":
                    gerada = GeradorCredenciaisIAM.gerar_passphrase(
                        valor, sufixo_numerico=self.chk_sufixo.get_active()
                    )
                else:
                    gerada = GeradorCredenciaisIAM.gerar_senha_aleatoria(
                        valor, evitar_ambiguos=self.chk_ambiguos.get_active()
                    )
            except ValueError as exc:
                self._registrar_log(f"Erro no gerador: {exc}")
                return
            self.entry_gerada.set_text(gerada)
            self._registrar_log(f"Credencial gerada ({tipo}, {valor}).")
            self._definir_senha(gerada)

        def _usar_gerada(self, *_args) -> None:
            gerada = self.entry_gerada.get_text()
            if gerada:
                self._definir_senha(gerada)

        def _carregar_exemplo(self) -> None:
            self._definir_senha("cavalo bateria prego correto janela")

        # ------------------------------------------------------- avaliação

        def _cancelar_debounce(self) -> None:
            if self._debounce_id is not None:
                try:
                    GLib.source_remove(self._debounce_id)
                except Exception:
                    pass
                self._debounce_id = None

        def _ao_digitar(self, *_args) -> None:
            self._cancelar_debounce()
            self._debounce_id = GLib.timeout_add(300, self._disparar_debounce)

        def _disparar_debounce(self) -> bool:
            self._debounce_id = None
            self._iniciar_avaliacao()
            return False

        def _contexto(self) -> list[str]:
            bruto = self.entry_contexto.get_text()
            return [parte.strip() for parte in bruto.replace("\n", ",").split(",") if parte.strip()]

        def _iniciar_avaliacao(self) -> None:
            senha = self.entry_senha.get_text()
            self._requisicao_id += 1
            req_atual = self._requisicao_id
            contexto = self._contexto() or None

            if not senha:
                res = ValidadorEntropiaIAM.avaliar_credencial("", checar_vazamento=False)
                self._ultimo_resultado = res
                self._atualizar_ui(res, consultando=False)
                return

            self._registrar_log(f"Avaliando: {mascarar_credencial(senha)}")
            res_local = ValidadorEntropiaIAM.avaliar_credencial(
                senha, checar_vazamento=False, contexto=contexto
            )
            self._ultimo_resultado = res_local
            self._atualizar_ui(res_local, consultando=True)

            def tarefa_hibp() -> None:
                try:
                    res_completo = ValidadorEntropiaIAM.avaliar_credencial(
                        senha,
                        checar_vazamento=True,
                        contexto=contexto,
                        timeout=HIBP_TIMEOUT_PADRAO,
                    )
                except Exception as exc:  # fail-open: mantém resultado local
                    res_completo = ValidadorEntropiaIAM.avaliar_credencial(
                        senha, checar_vazamento=False, contexto=contexto
                    )
                    res_completo.alertas.append(
                        f"Aviso: falha inesperada na consulta HIBP ({type(exc).__name__})."
                    )
                    res_completo.verificacao_hibp = "erro"
                GLib.idle_add(self._aplicar_se_atual, req_atual, res_completo, senha)

            threading.Thread(target=tarefa_hibp, daemon=True).start()

        def _aplicar_se_atual(self, req_id: int, res: ResultadoEntropia, senha: str) -> bool:
            if req_id != self._requisicao_id:
                return False
            self._ultimo_resultado = res
            self._atualizar_ui(res, consultando=False)
            self._registrar_log(
                f"Resultado: {res.nivel_conformidade} — "
                f"{res.entropia_efetiva_bits:.2f} bits efetivos, {res.pontuacao}/100."
            )
            self._eventos.append({
                "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
                "credencial_mascarada": mascarar_credencial(senha),
                "resultado": res.para_dict(),
            })
            return False

        def _atualizar_ui(self, res: ResultadoEntropia, consultando: bool = False) -> None:
            self.lbl_entropia.set_label(
                f"{res.entropia_efetiva_bits:.2f} bits / {res.entropia_teorica_bits:.2f} bits"
            )
            self._remover_classes(self.lbl_vazamento, ("card-valor-aviso", "card-valor-erro", "card-valor-ok"))
            if consultando:
                self.lbl_vazamento.set_label("Consultando HIBP…")
                self.lbl_vazamento.add_css_class("card-valor-aviso")
                self.lbl_comum.set_label("Aguardando HIBP…")
                self.lbl_pam.set_label("Aguardando HIBP…")
            elif res.ocorrencias_vazamento > 0:
                self.lbl_vazamento.set_label(
                    f"{res.ocorrencias_vazamento:,} vazamentos!".replace(",", ".")
                )
                self.lbl_vazamento.add_css_class("card-valor-erro")
            elif res.verificacao_hibp == "erro":
                self.lbl_vazamento.set_label("Consulta indisponível (fail-open)")
                self.lbl_vazamento.add_css_class("card-valor-aviso")
            else:
                self.lbl_vazamento.set_label("Nenhum (0)")
                self.lbl_vazamento.add_css_class("card-valor-ok")

            if not consultando:
                self._remover_classes(self.lbl_comum, ("card-valor-ok", "card-valor-erro"))
                self._remover_classes(self.lbl_pam, ("card-valor-ok", "card-valor-erro"))
                if res.aprovada_usuario_comum:
                    self.lbl_comum.set_label("✓ Aprovada")
                    self.lbl_comum.add_css_class("card-valor-ok")
                else:
                    self.lbl_comum.set_label("✗ Reprovada")
                    self.lbl_comum.add_css_class("card-valor-erro")
                if res.aprovada_conta_privilegiada:
                    self.lbl_pam.set_label("✓ Aprovada")
                    self.lbl_pam.add_css_class("card-valor-ok")
                else:
                    self.lbl_pam.set_label("✗ Reprovada")
                    self.lbl_pam.add_css_class("card-valor-erro")

            classe = classe_para_resultado(res, consultando)
            self._remover_classes(self.lbl_nivel, self.CLASSES_NIVEL)
            self._remover_classes(self.barra, self.CLASSES_BARRA)
            self.lbl_nivel.set_label(res.nivel_conformidade if not consultando else "Verificando…")
            self.lbl_nivel.add_css_class(f"nivel-{classe}")
            self.barra.add_css_class(f"barra-{classe}")
            self.barra.set_fraction(min(max(res.pontuacao / 100.0, 0.0), 1.0))
            self.barra.set_text(
                f"{res.pontuacao}/100 · {res.nivel_conformidade if not consultando else 'consultando HIBP'}"
            )

            self.lbl_alertas.set_markup(_markup_lista(res.alertas, "Nenhum alerta."))
            self.lbl_recomendacoes.set_markup(_markup_lista(res.recomendacoes, "—"))

        @staticmethod
        def _remover_classes(widget: Gtk.Widget, classes: tuple[str, ...]) -> None:
            for classe in classes:
                widget.remove_css_class(classe)

        # ---------------------------------------------------------- log/export

        def _registrar_log(self, mensagem: str) -> None:
            hora = datetime.datetime.now().strftime("%Y/%m/%d %H:%M:%S")
            self._linhas_log.append(f"{hora} - {mensagem}")
            buf = self.txt_log.get_buffer()
            buf.set_text("\n".join(self._linhas_log))

        def _limpar_log(self, *_args) -> None:
            self._linhas_log.clear()
            self.txt_log.get_buffer().set_text("")
            self._registrar_log("Log limpo.")

        def _exportar_auditoria(self, *_args) -> None:
            agora = datetime.datetime.now()
            destino = Path.home() / f"iam_auditoria_{agora.strftime('%Y%m%d-%H%M%S')}.json"
            dados = {
                "versao": __version__,
                "gerado_em": agora.isoformat(timespec="seconds"),
                "eventos": self._eventos,
                "log": self._linhas_log,
            }
            try:
                destino.write_text(
                    json.dumps(dados, ensure_ascii=False, indent=2), encoding="utf-8"
                )
            except OSError as exc:
                self._registrar_log(f"Falha ao exportar relatório: {exc}")
                return
            self._registrar_log(f"Relatório exportado: {destino}")

    class AplicacaoIAM(Gtk.Application):
        def __init__(self) -> None:
            # NON_UNIQUE evita que uma segunda execução "some" ao delegar para
            # outra instância via D-Bus (ou falhar em sistemas sem D-Bus de sessão).
            super().__init__(
                application_id=APP_ID,
                flags=Gio.ApplicationFlags.NON_UNIQUE,
            )

        def do_activate(self) -> None:
            aplicar_css_seguro()
            janela = self.props.active_window
            if janela is None:
                janela = JanelaIAM(self)
            janela.present()

    def _aplicar_css() -> None:
        display = Gdk.Display.get_default()
        if display is None:
            return
        provider = Gtk.CssProvider()
        if hasattr(provider, "load_from_string"):
            provider.load_from_string(CSS)
        else:  # GTK < 4.12
            provider.load_from_data(CSS.encode("utf-8"))
        Gtk.StyleContext.add_provider_for_display(
            display, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
        )

    def main(argv: list[str] | None = None) -> int:
        args = list(sys.argv if argv is None else argv)
        if "--version" in args or "--versao" in args:
            print(f"iam_validator GTK4 {__version__}")
            return 0
        app = AplicacaoIAM()
        try:
            return app.run([sys.argv[0]])
        except Exception as exc:  # pragma: no cover - sem display etc.
            print(f"Não foi possível iniciar a interface GTK4: {exc}", file=sys.stderr)
            return 1

    def aplicar_css_seguro() -> None:
        try:
            _aplicar_css()
        except Exception:
            pass


if __name__ == "__main__":
    raise SystemExit(main())
