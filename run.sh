#!/usr/bin/env bash
# One-tap launcher for the Integrated Security Assessment Toolkit.
#
# Just run:  ./run.sh
# It sets up the tool PATH, loads your API key if you've saved one, and
# opens the friendly interactive menu - no commands to memorise.

set -e
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# Make the Go-based scanners (subfinder/dnsx/httpx/nuclei/ffuf) findable.
export PATH="$HOME/.local/go/bin:$HOME/go/bin:$PATH"

# Optional: to enable the AI report, put your key(s) in this file:
#   echo 'export GROQ_API_KEY=your_key' > ~/.config/sectoolkit.env
# It is outside the repo and never committed. Without it, the toolkit
# still produces a full report using its built-in rule-based summary.
# A .env file in the project folder (copied from .env.example) also works.
if [ -f "$DIR/.env" ]; then
    set -a
    . "$DIR/.env"
    set +a
fi
if [ -f "$HOME/.config/sectoolkit.env" ]; then
    set -a
    . "$HOME/.config/sectoolkit.env"
    set +a
fi

exec "$DIR/venv/bin/python" "$DIR/main.py" menu
