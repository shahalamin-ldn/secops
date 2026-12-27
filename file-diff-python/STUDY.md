# Study guide: File activity diff checker

## In one sentence

It compares two snapshots of a folder, lists what was added, changed, deleted or renamed, and puts the changes that matter at the top.

## The analogy

"Spot the difference" between two photos of the same room, taken last night and this morning. Most changes are boring. A safe that's now open, a ransom note on the table, or the CCTV recordings missing are not.

## How it works

1. **A snapshot** lists every file with its size, SHA-256 fingerprint and modified time.
2. **Compare two snapshots** and every file is sorted into added, changed, deleted or renamed. A rename is spotted when a file vanishes and the same fingerprint appears elsewhere.
3. **The changes that matter go first:**
   - **Encrypted:** a file deleted and the same name plus `.locked` added (ransomware's signature).
   - **Ransom note:** a new `HOW_TO_DECRYPT` file.
   - **Machine speed:** 50+ files changed in 5 minutes.
   - **Start-up:** new files that run automatically.
   - **Secrets:** SSH keys, cloud credentials, `.env` files changed.
   - **Log deleted**, **hidden characters** in names, and **AI config** files changed.

## Words to know

- **Snapshot:** a record of a folder at one moment.
- **Hash (SHA-256):** a file's fingerprint. Change one byte and it changes completely.
- **Ransomware:** malware that encrypts files and demands payment.
- **Persistence:** how attackers make sure their program runs again after a restart.
- **Right-to-left character:** an invisible character that can make `exe` look like `pdf`.

## The AI-agent angle

- AI coding assistants read instruction files from the project folder: `AGENTS.md`, `CLAUDE.md`, `.cursorrules`, `mcp.json`. Edit one and the developer's own AI follows the attacker's instructions. These files look harmless to a human, so any change is flagged.
- 81 files encrypted in 180 seconds is a program, not a person.

## Its limits

- Two moments, nothing in between: a file created and deleted between snapshots is invisible.
- Modified times can be faked, so machine speed is a hint, not proof.
- A fingerprint proves a change, not who made it.

## Try it

1. Press **Compare the sample snapshots**.
2. Find the ransomware signs. How many files, and how fast?
3. Find the AI config change. Which file, and why is it dangerous?

## Check yourself

Q: How does the tool spot a renamed file?
A: A file disappears and a file with the identical fingerprint appears somewhere else.

Q: Why is a change to CLAUDE.md or AGENTS.md flagged?
A: AI coding assistants follow instructions in those files, so an attacker editing them can steer the developer's AI.

Q: What can't a snapshot comparison see?
A: Anything created and deleted between the two snapshots.
