# Contenedor del agente de la cola de Odoo: Claude Code y Codex (ChatGPT) sin modificar,
# con UNA cuenta para toda la cola. No tiene interfaz: lo maneja Odoo (la pantalla
# «Conexión del agente» de la app) a través del puente, con un secreto compartido.
# Aquí no hay base de datos, ni código, ni Docker: solo se llega a Odoo y a internet.
FROM node:22-bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends \
      tmux ca-certificates python3 procps util-linux \
    && rm -rf /var/lib/apt/lists/*
RUN npm install -g @anthropic-ai/claude-code @openai/codex && npm cache clean --force
RUN groupadd -g 10003 agente && useradd -m -d /home/agente -u 10201 -g agente -s /usr/sbin/nologin agente \
    && chmod 700 /home/agente
# Lo que la sesión no puede hacer nunca, la lance quien la lance: ni consola, ni ficheros, ni web.
COPY --chmod=644 managed-settings.json /etc/claude-code/managed-settings.json
RUN mkdir -m 755 /etc/codex
COPY --chmod=644 codex-requirements.toml /etc/codex/requirements.toml
COPY --chmod=644 tmux.conf /etc/tmux-agente.conf
COPY --chmod=755 puente.py /usr/local/bin/puente.py
ENV DISABLE_AUTOUPDATER=1
CMD ["python3", "/usr/local/bin/puente.py"]
