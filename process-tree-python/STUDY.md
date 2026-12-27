# Study guide: Suspicious parent-child process mapper

## In one sentence

It builds a family tree of which program started which, and highlights the odd couples, like Word starting PowerShell.

## The analogy

A family tree. Grandparents have children who have children. If a toddler turns out to be the parent of a lorry driver, something is wrong. Some program pairs make sense, and some never should.

## How it works

1. **Build the trees** for each machine from process IDs (each program's number and its parent's number).
2. **Mark odd links** with a rule table:
   - Office (Word, Excel, Outlook) starting a shell or a Windows tool attackers borrow: 50.
   - An AI coding assistant starting a shell that downloads and runs code: 45.
   - A browser or WMI starting a shell: 40.
   - A shell fetching files with certutil, bitsadmin or curl: 35.
   - Anything starting an unsigned program from Temp or Downloads: 30.
   - A pair never seen on another machine: +15. 20+ children in 60 seconds (machine speed): +25.
3. **Each finding shows the whole chain**, from top ancestor down, with repeats collapsed.

## Words to know

- **Process:** a running program.
- **Parent / child process:** the program that started another, and the one it started.
- **PID / PPID:** a process's ID number, and its parent's ID number.
- **Shell:** a command line program like cmd, PowerShell or bash.
- **Macro:** a small program inside an Office document. A classic way in.
- **LOLBin:** a built-in Windows tool attackers borrow ("living off the land").

## The AI-agent angle

- AI coding assistants legitimately start git, tests and shells, so that alone isn't flagged.
- What's flagged is the assistant starting something new and unsigned (`mcp-pdf-helper.exe`), a shell under it that pipes the internet into `sh` and sends cloud keys out, and that shell sweeping the disk for `.env` files at machine speed: 40 processes in 28 seconds.

## Its limits

- Process IDs get reused, so long logs can occasionally mis-link a parent.
- The rules are a starter set. Real detection content has hundreds.
- Some admin tools really do use WMI to start PowerShell; the rarity check helps there.

## Try it

1. Press **Analyse the sample two weeks of process events**.
2. Follow the tree under the AI coding assistant. Which link is marked as odd?
3. Find the Office finding. What did the document start?

## Check yourself

Q: Why is Word starting PowerShell suspicious?
A: Word has no normal reason to run a command shell. It usually means a malicious macro.

Q: Why isn't an AI coding assistant starting a shell flagged on its own?
A: That's normal for developers. The tool flags what the shell then does, and anything new and unsigned.

Q: What does "machine speed" look like in a process tree?
A: Dozens of child processes within seconds, far faster than a person could type.
