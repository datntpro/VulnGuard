# File Assistant — Quick Start

Chat with your own files in plain language. Pick a few files, ask a question, and
VulnGuard answers using a local AI model (Ollama) — nothing leaves your machine.

## Open it

File Assistant is for **ADMIN** accounts only. Other roles get a "permission
denied" response.

1. Sign in to the VulnGuard web UI as an admin.
2. In the left sidebar, click **File Assistant**.
   (Or go straight to `/static/file-assistant.html`.)

File Assistant is on by default. If you don't see it, an admin has turned it off;
it is controlled by the `FEATURE_FILE_ASSISTANT` setting (default: on).

## Ask about files

1. Click **New session**.
2. Choose **1 to 3 files** to chat with.
3. Type your question and send it. The answer streams back in real time.

Supported file types include PDF, DOCX, CSV, and common code and text files.
Large files are chunked and summarised automatically, so you can ask about them
without pasting anything.

Examples:

- "Summarise this report in five bullet points."
- "What does this script do, and is anything risky?"
- "Compare these two files and list the differences."

## Good to know

- **Local only.** Answers come from a local Ollama model, so your files stay on
  your machine. Ollama must be running for File Assistant to reply.
- **Up to 3 files per session.** Start a new session to switch to other files.
- **Sessions are shared between admins.** Every admin can open every session,
  including the answers and file excerpts in it, and can delete it. Past sessions
  are in the list on the left.

## Trouble?

- *Asked to sign in again* — your session expired; log back in and reopen File
  Assistant.
- *No reply / model error* — make sure Ollama is running and a model is pulled
  (for example `llama3.2`). Ask your admin if you're unsure.

For implementation details, the specification, and dev notes, see
[`docs/file-assistant/dev/`](dev/).
