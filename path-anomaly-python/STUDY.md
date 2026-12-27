# Study guide: Executable path anomaly detector

## In one sentence

It flags programs running from places they shouldn't, like a system program outside System32 or anything running from the Downloads folder.

## The analogy

A kitchen where everything has its cupboard. Knives live in the knife block. A knife found in the kids' toy box, or a "knife" that's actually something else with a knife sticker on it, gets a second look.

## How it works

It scores each program by where it runs from and what it's called:

- A Windows system program (svchost, lsass, powershell) running outside System32: 50.
- A name one letter away from a system program, like `scvhost.exe`: 45.
- Invisible or right-to-left characters in the name: 45.
- A double extension like `invoice.pdf.exe`: 40.
- Running from Temp, Downloads, Public, AppData or the Recycle Bin: 25.
- Not signed, or started by an AI coding assistant: +10 each.

**Learning what's normal:** Teams and OneDrive live in AppData on every machine. When a program runs from the same folder on 20% or more of machines, the folder points are forgiven, unless it's pretending to be a system program.

## Words to know

- **Path:** where a file lives, like `C:\Windows\System32\svchost.exe`.
- **System32:** the folder where Windows keeps its own programs.
- **Masquerading:** disguising malware with a trusted program's name.
- **Double extension:** `invoice.pdf.exe` looks like a PDF but is a program.
- **Code signing:** a digital signature showing who made a program.
- **User-writable folder:** somewhere any user can save files, so attackers can too.

## The AI-agent angle

- AI agent tooling (plugins, MCP servers, downloaded helpers) often runs straight out of Downloads or Temp, where nobody installed or checked it.
- In the sample, an unsigned `mcp-pdf-helper.exe` started by the coding assistant from Downloads is flagged, while the assistant itself, properly installed on both developer machines, stays quiet.

## Its limits

- The system-program and folder rules cover Windows paths only.
- Some real software installs badly and will be flagged until it's widespread or allowlisted.
- A clean path proves nothing: an attacker with admin rights can write into System32.

## Try it

1. Press **Analyse the sample two weeks of process events**.
2. Find the fake `svchost.exe`. Where is it running from?
3. Find Teams or OneDrive. Why isn't it flagged even though it runs from AppData?

## Check yourself

Q: Why is svchost.exe outside System32 so suspicious?
A: The real one only lives in System32, so a copy elsewhere is almost certainly malware borrowing its name.

Q: How does the tool avoid flagging Teams in AppData?
A: It runs from the same folder on most machines, so the tool learns that's normal.

Q: Why do plugins for AI tools often trip this check?
A: They're frequently downloaded and run straight from Downloads or Temp without being installed or checked.
