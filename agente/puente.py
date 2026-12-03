#!/usr/bin/env python3
"""Puente entre Odoo y el agente de la cola.

Odoo (la pantalla «Conexión del agente») manda aquí cada orden: estado de la cuenta, iniciar o
terminar la conexión, dejar la dirección del conector de la cola, procesar la cola y arrancar o
parar la sesión remota. No hay ventanas de terminal ni otra interfaz.

Protocolo: POST / con JSON {"op": "...", "args": {...}} y cabecera «Authorization: Bearer
<secreto>». Responde JSON. El secreto está en /run/agente.secret (solo lo lee root) y lo comparte
con Odoo su fichero de configuración. Este proceso corre como root solo para lanzar cada cosa
con el usuario «agente», con un entorno limpio.

Claude Code va siempre restringido: sin herramientas propias (ni consola, ni ficheros, ni web;
lo impone además /etc/claude-code/managed-settings.json) y con un único servidor MCP, la cola de
Odoo. A Codex no se le puede quitar la consola: va en solo lectura, sin red y sin pedir permisos.
"""
import hmac
import json
import os
import pwd
import re
import subprocess
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

PORT = int(os.environ.get("AGENTE_PORT", "7690"))
USER = os.environ.get("AGENTE_USER", "agente")
SECRET_FILE = os.environ.get("AGENTE_SECRET_FILE", "/run/agente.secret")
TMUX_CONF = "/etc/tmux-agente.conf"
ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]|\x1b\][^\x07]*\x07|\x1b[=>()][0-9A-B]?")
CODE = re.compile(r"[A-Za-z0-9_\-#.~]{8,400}")
TOKEN = re.compile(r"[A-Za-z0-9_\-]{20,200}")
URL = re.compile(r"https?://[A-Za-z0-9._\-]+(:\d+)?(/[A-Za-z0-9._\-/]*)?")
HEADER = re.compile(r"[A-Za-z0-9\-]{1,40}")
VALUE = re.compile(r"[A-Za-z0-9 ._\-^$()|\\]{0,200}")
NAME = re.compile(r"[\w .·\-]{1,60}")
MCP = "cola"   # nombre del conector dentro del asistente
SYSTEM = (
    "Eres el agente de la cola de trabajos de Odoo. Solo tienes las herramientas del servidor MCP "
    "«cola»: úsalas para procesar los trabajos pendientes siguiendo las instrucciones que da el "
    "propio conector. Responde en español y breve. No inventes: si un documento no se lee, "
    "devuelve el trabajo como fallido con el motivo."
)
PROMPT = "Procesa la cola: revisa cuántos trabajos esperan y trátalos uno a uno hasta vaciarla."


def secret() -> str:
    try:
        return open(SECRET_FILE).read().strip()
    except OSError:
        return ""


def seat():
    return pwd.getpwnam(USER)


def env(pw) -> dict:
    return {"HOME": pw.pw_dir, "USER": pw.pw_name, "LOGNAME": pw.pw_name, "TERM": "xterm-256color",
            "LANG": "C.UTF-8", "PATH": "/usr/local/bin:/usr/bin:/bin", "DISABLE_AUTOUPDATER": "1",
            "ENABLE_CLAUDEAI_MCP_SERVERS": "false", "BROWSER": "/bin/false"}


def become(pw):
    def run():
        if os.getuid() == 0:
            os.setgid(pw.pw_gid)
            os.initgroups(pw.pw_name, pw.pw_gid)
            os.setuid(pw.pw_uid)
        os.umask(0o077)
        work = os.path.join(pw.pw_dir, "trabajo")
        os.makedirs(work, exist_ok=True)
        os.chdir(work)
    return run


def sh(*cmd, timeout=40):
    pw = seat()
    try:
        p = subprocess.run(cmd, env=env(pw), preexec_fn=become(pw), capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return 124, ""
    return p.returncode, ANSI.sub("", (p.stdout + p.stderr).decode("utf-8", "replace"))


def tmux(*args, **kw):
    return sh("tmux", "-f", TMUX_CONF, *args, **kw)


def pane(name):
    code, out = tmux("capture-pane", "-p", "-J", "-t", name)
    return out if code == 0 else None


def alive(name) -> bool:
    return tmux("has-session", "-t", name)[0] == 0


def quote(args) -> str:
    return " ".join("'" + a.replace("'", "'\\''") + "'" for a in args)


def restricted() -> list:
    home = seat().pw_dir
    return ["claude", "--restricted", "--tools", "", "--strict-mcp-config", "--mcp-config", f"{home}/cola-mcp.json",
            "--allowedTools", f"mcp__{MCP}", "--append-system-prompt", SYSTEM]


def configured() -> bool:
    return sh("sh", "-c", 'test -s "$HOME/cola-mcp.json"')[0] == 0


# --- Órdenes --------------------------------------------------------------------------------------

def claude_status() -> dict:
    info = {"logged": False, "email": "", "plan": "", "login_url": "", "remote": False, "remote_state": "parada",
            "remote_url": ""}
    _, out = sh("claude", "auth", "status")
    found = re.search(r"\{.*\}", out, re.S)
    try:
        status = json.loads(found.group(0)) if found else {}
    except ValueError:
        status = {}
    info.update(logged=bool(status.get("loggedIn")), email=status.get("email") or "",
                plan=status.get("subscriptionType") or "")
    if not info["logged"]:
        url = re.search(r"https://\S+", pane("login") or "")
        info["login_url"] = url.group(0) if url else ""
    text = pane("rc")
    if text is not None:
        # Preguntas iniciales de la sesión remota: confiar en la carpeta, activarla y compartirla.
        last = text.strip().splitlines()[-1] if text.strip() else ""
        answer = ("y" if re.search(r"\[y/N\]\s*$|\(y/n\)\s*$", last)
                  else "1" if re.search(r"Choose \[1/2\].*:\s*$", last) else "")
        if answer:
            tmux("send-keys", "-t", "rc", answer, "Enter")
            info["remote_state"] = "configurando"
        elif "Connected" in text:
            found = re.search(r"https://claude\.ai/code\S*", text)
            info.update(remote=True, remote_state="conectada",
                        remote_url=found.group(0) if found else "https://claude.ai/code")
        else:
            info["remote_state"] = "arrancando"
    return info


def codex_status() -> dict:
    info = {"logged": False, "login_url": "", "login_code": "", "remote": False, "remote_state": "parada"}
    info["logged"] = "Logged in" in sh("codex", "login", "status")[1]
    if not info["logged"]:
        text = pane("cxlogin") or ""
        url = re.search(r"https://auth\.openai\.com/\S+", text)
        code = re.search(r"\b[A-Z0-9]{4}-[A-Z0-9]{4,6}\b", text)
        if url and code:
            info.update(login_url=url.group(0), login_code=code.group(0))
    elif sh("pgrep", "-u", USER, "-f", "app-server --remote-control")[0] == 0:
        info.update(remote=True, remote_state="conectada")
    return info


def op_status(args):
    log = f"{seat().pw_dir}/cola.log"
    return {"configured": configured(), "running": alive("cola"),
            "log": sh("tail", "-c", "4000", log)[1] if sh("test", "-s", log)[0] == 0 else "",
            "claude": claude_status(), "codex": codex_status()}


def op_prepare(args):
    """Deja en el agente la dirección y la clave del conector de la cola (y nada más), para los
    dos asistentes. Lo que hubiera abierto se cierra: llevaba la clave anterior."""
    url, token, headers = str(args.get("mcp_url", "")), str(args.get("token", "")), args.get("headers") or {}
    if not URL.fullmatch(url) or not TOKEN.fullmatch(token) or not isinstance(headers, dict) or len(headers) > 5 \
            or any(not HEADER.fullmatch(str(k)) or not VALUE.fullmatch(str(v)) for k, v in headers.items()):
        return {"error": "dirección, clave o cabeceras no válidas"}
    for name in ("cola", "rc"):
        tmux("kill-session", "-t", name)
    sh("codex", "remote-control", "stop")
    heads = dict({str(k): str(v) for k, v in headers.items()}, Authorization=f"Bearer {token}")
    claude = json.dumps({"mcpServers": {MCP: {"type": "http", "url": url, "headers": heads}}})
    codex = ('approval_policy = "never"\nsandbox_mode = "read-only"\n\n'
             f'[mcp_servers.{MCP}]\nurl = "{url}"\ndefault_tools_approval_mode = "approve"\n'
             "http_headers = { " + ", ".join(f'"{k}" = {json.dumps(v)}' for k, v in heads.items()) + " }\n")
    script = ('umask 077; mkdir -p "$HOME/.codex" "$HOME/trabajo" && printf %s "$1" > "$HOME/cola-mcp.json" && '
              'printf %s "$1" > "$HOME/trabajo/.mcp.json" && printf %s "$2" > "$HOME/.codex/config.toml" && '
              'printf %s "$3" > "$HOME/trabajo/AGENTS.md" && printf %s "$3" > "$HOME/trabajo/CLAUDE.md"')
    code, out = sh("sh", "-c", script, "sh", claude, codex, SYSTEM)
    return {"error": out.strip()[:200] or "no se pudo preparar el agente"} if code else op_status(args)


def op_unprepare(args):
    """Retira del agente la dirección y la clave del conector y para lo que estuviera en marcha."""
    for name in ("cola", "rc"):
        tmux("kill-session", "-t", name)
    sh("codex", "remote-control", "stop")
    sh("sh", "-c", 'rm -f "$HOME/cola-mcp.json" "$HOME/trabajo/.mcp.json" "$HOME/.codex/config.toml"')
    return op_status(args)


def op_login_start(args):
    if args.get("tool") == "codex":
        tmux("kill-session", "-t", "cxlogin")
        tmux("new-session", "-d", "-s", "cxlogin", "-x", "200", "-y", "50",
             quote(["codex", "login", "--device-auth"]) + "; sleep 30")
        for _ in range(12):
            time.sleep(1.5)
            if codex_status()["login_code"]:
                break
        return op_status(args)
    tmux("kill-session", "-t", "login")
    tmux("new-session", "-d", "-s", "login", "-x", "400", "-y", "50", quote(["claude", "auth", "login"]))
    for _ in range(12):
        time.sleep(1.5)
        if re.search(r"https://\S+", pane("login") or ""):
            break
    return op_status(args)


def op_login_code(args):
    code = str(args.get("code", "")).strip()
    if not CODE.fullmatch(code):
        return {"error": "El código no tiene el formato esperado. Cópialo completo de la página de Claude."}
    if pane("login") is None:
        return {"error": "La conexión ha caducado. Vuelve a iniciar la conexión de la cuenta."}
    tmux("send-keys", "-t", "login", "-l", code)
    tmux("send-keys", "-t", "login", "Enter")
    for _ in range(12):
        time.sleep(2)
        if claude_status()["logged"]:
            break
    tmux("kill-session", "-t", "login")
    info = op_status(args)
    if not info["claude"]["logged"]:
        info["error"] = "Claude no ha aceptado el código. Vuelve a iniciar la conexión y repite el proceso."
    return info


def op_logout(args):
    tool = "codex" if args.get("tool") == "codex" else "claude"
    for name in ("cola", "cxlogin") if tool == "codex" else ("cola", "login", "rc"):
        tmux("kill-session", "-t", name)
    if tool == "codex":
        sh("codex", "remote-control", "stop")
    sh(*(["codex", "logout"] if tool == "codex" else ["claude", "auth", "logout"]))
    return op_status(args)


def pick(args):
    tool = args.get("tool")
    if tool in ("claude", "codex"):
        return tool
    return "claude" if claude_status()["logged"] else "codex" if codex_status()["logged"] else None


def op_run(args):
    """Una pasada de la cola, sin ventana: termina sola. Lo que escribe queda en cola.log."""
    if alive("cola"):
        return dict(op_status(args), already=True)
    if not configured():
        return {"error": "El agente no tiene todavía la dirección del conector de la cola."}
    tool = pick(args)
    if tool is None:
        return {"error": "No hay ninguna cuenta conectada."}
    prompt = str(args.get("prompt") or PROMPT)[:4000]
    home = seat().pw_dir
    if tool == "codex":
        command = ["codex", "exec", "--skip-git-repo-check", "-s", "read-only", "-c", 'approval_policy="never"', prompt]
    else:
        command = restricted() + ["--permission-mode", "dontAsk", "--max-turns", str(int(args.get("max_turns") or 400)),
                                  "--no-session-persistence", "-p", prompt]
    code, out = tmux("new-session", "-d", "-s", "cola", "-x", "200", "-y", "50",
                     quote(command) + f" < /dev/null > {home}/cola.log 2>&1")
    return dict(op_status(args), tool=tool, error=out.strip() if code else "")


def op_stop(args):
    tmux("kill-session", "-t", "cola")
    return op_status(args)


def op_remote_start(args):
    """Sesión remota: la cuenta conectada ve al agente en su aplicación de Claude o ChatGPT y
    puede hablarle desde ahí. Sigue restringida a las herramientas de la cola."""
    tool = pick(args)
    if tool is None:
        return {"error": "No hay ninguna cuenta conectada."}
    if not configured():
        return {"error": "El agente no tiene todavía la dirección del conector de la cola."}
    name = str(args.get("name") or "Agente de la cola")
    if not NAME.fullmatch(name):
        return {"error": "nombre de sesión no válido"}
    if tool == "codex":
        sh("codex", "remote-control", "start")
        code, out = sh("codex", "remote-control", "pair", "--json")
        found = re.search(r"\{.*\}", out, re.S)
        return dict(op_status(args), tool=tool, pair=json.loads(found.group(0)) if found and code == 0 else {})
    if not alive("rc"):
        tmux("new-session", "-d", "-s", "rc", "-x", "250", "-y", "50",
             quote(["claude", "remote-control", "--name", name, "--spawn=same-dir"]))
    for _ in range(8):
        time.sleep(1.5)
        if claude_status()["remote"]:
            break
    return dict(op_status(args), tool=tool)


def op_remote_stop(args):
    tmux("kill-session", "-t", "rc")
    sh("codex", "remote-control", "stop")
    return op_status(args)


OPS = {"status": op_status, "prepare": op_prepare, "unprepare": op_unprepare, "login_start": op_login_start,
       "login_code": op_login_code, "logout": op_logout, "run": op_run, "stop": op_stop,
       "remote_start": op_remote_start, "remote_stop": op_remote_stop}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):   # sin registro por petición: no escribir nunca claves
        pass

    def reply(self, status, data):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.reply(200 if self.path == "/health" else 404, {"ok": self.path == "/health"})

    def do_POST(self):
        given, good = self.headers.get("Authorization", ""), secret()
        if not good or not hmac.compare_digest(given.encode(), f"Bearer {good}".encode()):
            return self.reply(401, {"error": "no autorizado"})
        try:
            length = int(self.headers.get("Content-Length") or 0)
            if not 0 < length <= 65536:
                raise ValueError
            data = json.loads(self.rfile.read(length))
            op, args = OPS[data["op"]], data.get("args") or {}
            if not isinstance(args, dict):
                raise ValueError
        except (ValueError, KeyError, TypeError):
            return self.reply(400, {"error": "orden no válida"})
        try:
            self.reply(200, op(args))
        except Exception as exc:  # noqa: BLE001 - el puente no debe caerse por una orden
            self.reply(500, {"error": f"{type(exc).__name__}: {exc}"[:300]})


if __name__ == "__main__":
    print(f"Puente del agente de la cola en el puerto {PORT}.", flush=True)
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
