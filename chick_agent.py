import os
import re
import subprocess

from pathlib import Path
from dotenv import load_dotenv
from anthropic import Anthropic

try:
    import readline
    readline.parse_and_bind('set bind-tty-special-chars off')
    readline.parse_and_bind('set input-meta on')
    readline.parse_and_bind('set output-meta on')
    readline.parse_and_bind('set convert-meta off')
except ImportError:
    pass

load_dotenv(override=True)
if os.getenv("ANTHROPIC_BASE_URL"):
    os.environ.pop("ANTHROPIC_AUTH_TOKEN", None)

WORKDIR = Path.cwd()
client = Anthropic(base_url = os.getenv("ANTHROPIC_BASE_URL"))
MODEL = os.environ["MODEL_ID"]

ENVIRONMENT_PROMPT = (
    "Windows: the bash tool runs through cmd.exe; use cmd.exe syntax, not Unix "
    "Bash or PowerShell syntax, and prefer dedicated file tools for file operations"
    if os.name == "nt"
    else "Unix-like: the bash tool runs the system shell"
)

SYSTEM = (
    f"You are a coding agent at {WORKDIR}. Environment: {ENVIRONMENT_PROMPT}. "
    "Use tools to solve tasks. Act, don't explain."
)


# -- Five tools implementations --
def safe_path(p: str) -> Path:
    path = (WORKDIR / p).resolve()
    if not path.is_relative_to(WORKDIR):
        raise ValueError(f"Path escapes workspace: {p}")
    return path


def run_bash(command: str) -> str:
    dangerous = ["rm -rf /", "sudo", "shutdown", "reboot", "> /dev/"]
    if any(d in command for d in dangerous):
        return "Error: Dangerous command blocked"
    try:
        r = subprocess.run(command, shell=True, cwd=WORKDIR,
                           capture_output=True, text=True, errors="replace",
                           timeout=120)
        out = (r.stdout + r.stderr).strip()
        return out[:50000] if out else "(no output)"
    except subprocess.TimeoutExpired:
        return "Error: Timeout (120s)"
    except (FileNotFoundError, OSError) as e:
        return f"Error: {e}"

def run_read(path: str, limit: int | None = None) -> str:
    try:
        lines = safe_path(path).read_text(encoding="utf-8").splitlines()
        if limit and limit < len(lines):
            lines = lines[:limit] + [f"... ({len(lines) - limit} more lines)"]
        return "\n".join(lines)
    except Exception as e:
        return f"Error: {e}"

def run_write(path: str, content: str) -> str:
    try:
        file_path = safe_path(path)
        file_path.parent.mkdir(parents=True, exist_ok=True)
        file_path.write_text(content, encoding="utf-8")
        return f"Wrote {len(content)} bytes to {path}"
    except Exception as e:
        return f"Error: {e}"

def run_edit(path: str, old_text: str, new_text: str) -> str:
    try:
        file_path = safe_path(path)
        text = file_path.read_text(encoding="utf-8")
        if old_text not in text:
            return f"Error: text not found in {path}"
        file_path.write_text(text.replace(old_text, new_text, 1), encoding="utf-8")
        return f"Edited {path}"
    except Exception as e:
        return f"Error: {e}"

def run_glob(pattern: str) -> str:
    import glob as g
    try:
        matches = sorted({
            match for match in g.glob(
                pattern, root_dir=WORKDIR, recursive=True)
            if (WORKDIR / match).resolve().is_relative_to(WORKDIR)
        })
        shown = matches[:200]
        if len(matches) > 200:
            shown.append("... (more matches omitted; narrow the pattern)")
        return "\n".join(shown) if shown else "(no matches)"
    except Exception as e:
        return f"Error: {e}"

    
# -- tool definitions that LLM consume --
TOOLS = [
    {"name": "edit_file", "description": "Replace exact text in a file once.",
     "input_schema": {
        "type": "object",
        "properties": {"path": {"type": "string"},
                       "old_text": {"type": "string"},
                       "new_text": {"type": "string"}},
        "required": ["path", "old_text", "new_text"]}},

    {"name": "read_file", "description": "Read the contents of a file.",
     "input_schema": {
         "type": "object",
         "properties": {"path": {"type": "string"},
                        "limit": {"type": "integer"}},
         "required": ["path"]}},
    
    {"name": "glob", "description": "Find files matching a glob pattern; ** matches recursively.",
     "input_schema": {"type": "object", "properties": {"pattern": {"type": "string"}}, "required": ["pattern"]}},
    {"name": "write_file", "description": "Write content to a file.",
     "input_schema": {"type": "object", "properties": {"path": {"type": "string"}, "content": {"type": "string"}}, "required": ["path", "content"]}},
    {"name": "bash", "description": "Run a shell command.",
     "input_schema": {"type": "object", "properties": {"command": {"type": "string"}}, "required": ["command"]}},   
]

# -- dispatch map --
TOOL_HANDLERS = {
    "bash": run_bash, "glob": run_glob,
    "read_file": run_read, "write_file": run_write, "edit_file": run_edit,
}

# -- Gate1 Deny List -- forbidden operations | Denied immediately, not executed
DENY_LIST = [
    "rm -rf /", "sudo", "shutdown", "reboot",
    "mkfs", "dd if=", "> /dev/sda",
]

DESTRUCTIVE = ["rm ", "> /etc/", "chmod 777"]

def check_deny_list(command: str) -> str | None:
    """A hard deny list. Check first; if matched, return a block messsage."""
    for pattern in DENY_LIST:
        if pattern in command:
            return f"Blocked: {pattern} is on the deny list"
    return None

# -- Gate2 Rule matching -- Content-dependent operations outside the workspace, 'rm' files | Passed to Gate 3 
# What to ask the user. Each rule specifies a tool and a check condition.

DESTRUCTIVE_COMMAND_WORD = re.compile(
    r"(?i)(?:^|[;&|()\n])\s*(?:rm|del)(?=\s|$|[;&|()])"
)

def contains_destructive_command(command: str) -> bool:
    """"Check if the command contains destructive operations like 'rm' or 'del'."""
    return bool(DESTRUCTIVE_COMMAND_WORD.search(command))

PERMISSION_RULES = [
    {
        "tools": ["read_file", "write_file", "edit_file"],
        "check": lambda args: not (WORKDIR / args.get("path", "")).resolve().is_relative_to(WORKDIR),
        "message": "Access outside the workspace"
    },
    {
        "tools": ["bash"],
        "check": lambda args: contains_destructive_command(args.get("command", "")) or any( kw in args.get("command", "") for kw in ["rm ", "chmod 777", "> /etc/"]),
        "message": "Potentially destructive command"
    }
]

def check_rules(tool_name: str, args: dict) -> str | None:
    """" get the permission check, return message"""
    for rule in PERMISSION_RULES:
        if tool_name in rule["tools"] and rule["check"](args):
            return rule["message"]
    return None

# -- Gate 3: after a rule matches, pause for user input and decide.
def ask_user(tool_name: str, args: dict, reason: str) -> str:
    """Ask user to make decision deny or approve """
    print(f"\n⚠  {reason}")
    print(f"   Tool: {tool_name}({args})")
    choice = input("   Allow? [y/N] ").strip().lower()
    return "allow" if choice in ("y", "yes") else "deny"


# -- Hook registry and trigger
HOOKS = {
    "UserPromptSubmit":[],
    "PreToolUse": [],
    "PostToolUse":[],
    "Stop":[],
}

def register_hook(event: str, callback):
    HOOKS[event].append(callback)

def trigger_hooks(event: str, *args):
    for callback in HOOKS[event]:
        result = callback(*args)
        if result is not None: # a hook result blocks this tool call
            return result
    return None

# -- UserPromptSubmit triggers after user input and before entering the LLM
def context_inject_hook(query: str) -> str | None:
    """Inject current working directory info into every prompt."""
    print(f"\033[90m[HOOK] UserPromptSubmit: working in {WORKDIR}\033[0m")
    return None 


# -- PreToolUse / PostToolUse hooks before and after tool executions
# PretoolUse: permission check, deny or approve
def permission_hook(block):
    """"PreToolUse: check permission logic here."""
    if block.name == "bash":
        command = block.input.get("command", "")
        for pattern in DENY_LIST:
            if pattern in command:
                print(f"\n\033[31m[blocked] '{pattern}'\n\033[0m")
                return "Permission denied by deny list"
        if contains_destructive_command(command) or any(kw in command for kw in DESTRUCTIVE):
                print(f"\n\033[33m[permission] Potentially destructive command\033[0m")
                print(f"    Tool: {block.name}({block.input})")
                choice = input("    Allow?[y/N] ").strip().lower()
                if choice not in ("yes", "y"): return "Permission denied by User"
    
    # 
    if block.name in ("edit_file","write_file","read_file"):
        path = block.input.get("path", "" )
        if not (WORKDIR / path).resolve().is_relative_to(WORKDIR):
            print(f"\n\033[33m[permission] Path is outside the workspace\033[0m")
            print(f"    Tool: {block.name}({block.input})")
            choice = input("    Allow?[y/N] ").strip().lower()
            if choice not in ("yes", "y"): return "Permission denied by User"

    return None

# PreToolUse: logging
def log_hook(block):
    """PreToolUse: log every tool call."""
    args_preview = str(list(block.input.values())[:2])[:60]
    print(f"\033[90m[HOOK] {block.name}({args_preview})\033[0m")
    return None

# PostToolUse: large output reminder
def large_output_hook(block, output):
    """Large output reminder."""
    if len(str(output)) > 100000:
        print(f"\033m[HOOK] Large output from {block.name}: {len(str(output))} chars\033[0m]")
    return None

# Stop
def summary_hook(messages: list) -> str | None:
    """"make summary of this session when agent loop is about to exit"""
    tool_count = sum( 1 for m in messages
                     for b in (m.get("content") if isinstance(m.get("content"), list) else [])
                     if isinstance(b, dict) and b.get("type") == "tool_result" )
    print(f" [HOOK] Stop: session used {tool_count} tool calls.")
    return None # return None = allow stop, return string = force continue loop

register_hook("UserPromptSubmit", context_inject_hook)
register_hook("PreToolUse", permission_hook)
register_hook("PreToolUse", log_hook)
register_hook("PostToolUse", large_output_hook)
register_hook("Stop", summary_hook)


# All three gates chained together, insert before tool execution
def check_permission(block) -> bool:
    """all three gates chained together"""
    args = block.input
    tool_name = block.name
    
    # Gate 1
    if block.name == "bash":
        reason = check_deny_list(args.get("command", None))
        if reason:
            print(f"\n⛔ {reason}")
            return False

    # Gate 2 + 3
    reason = check_rules(tool_name, args) 
    if reason:
        decision = ask_user(tool_name, args, reason)
        if decision == "deny": 
            return False

    return True


#  --- Loop ---
def agent_loop(messages: list):
    """A loop: keep going when the model call a tool, stop when it doesn't. 
    The loop checks the reponse content blocks directly:
    | Model requests a tool call | Execute -> feed result back -> continue |
    | Model didn't call a tool | Exit loop |"""

    while True:
        response = client.messages.create(
            model=MODEL, system=SYSTEM,  messages=messages,
            tools=TOOLS,   max_tokens=8000,
        )

        messages.append({"role": "assistant", "content": response.content})

        tool_calls = [block for block in response.content if block.type == "tool_use"]
        if not tool_calls:
            force = trigger_hooks("Stop", messages)
            if force:
                # hook returned a message -> inject into messages and continue loop
                messages.append({"role": "user", "content": force})
                continue
            return

        # store all outcomes tools generated
        results = []
        for block in tool_calls:
            print(f"\033[33m> {block.name}\033[0m")
            blocked = trigger_hooks("PreToolUse", block)
            if blocked is not None:
                results.append({"type": "tool_result", "tool_use_id": block.id, "content": str(blocked)})
                continue

            handler = TOOL_HANDLERS.get(block.name)
            output = handler(**block.input) if handler else f"Unknown tool: {block.name}"

            trigger_hooks("PostToolUse", block, output)
            results.append({"type": "tool_result", "tool_use_id": block.id, "content": output})
        
        messages.append({"role": "user", "content": results})


if __name__ == "__main__":
    print("Chick agent started. Type your query and press Enter. Type q to quit.")

    history = []
    while True:
        try:
            # \001/\002 tell Readline the ANSI escapes have zero display width.
            query = input("\001\033[36m\002s02 >> \001\033[0m\002")
        except (EOFError, KeyboardInterrupt):
            break
        if not query.strip():
            continue
        if query.strip().lower() in ("q", "exit"):
            break
        trigger_hooks("UserPromptSubmit", query)
        history.append({"role": "user", "content": query})
        agent_loop(history)
        for block in history[-1]["content"]:
            if getattr(block, "type", None) == "text":
                print(block.text)
        print()