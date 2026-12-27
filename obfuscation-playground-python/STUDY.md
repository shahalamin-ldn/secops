# Study guide: Command obfuscation playground

## In one sentence

See how attackers disguise commands, and how a detector takes the disguise off one step at a time.

## The analogy

A disguise kit and a detective side by side. On one side you put a fake moustache, glasses and a hat on a harmless person. On the other, the detective removes them layer by layer until the real face shows. A person wearing three disguises at once is suspicious in itself.

## How it works

1. **Disguise (left):** type a harmless command and see it disguised six ways: Base64, string splitting (`'Wri'+'te-'`), backticks inside words, mixed case, carets for cmd.exe, and character codes. Each comes with why it fools a simple search.
2. **Take it off (right):** paste any command and it undoes those tricks step by step, shows each step, scores how disguised it was, and shows the recovered command.
3. **Only harmless commands can be disguised**: a fixed allowlist like `Write-Output`, `whoami` and `Get-Date`. The reveal side accepts anything, because that's the defender's job.

## Words to know

- **Obfuscation:** disguising code so it's hard to read or search for.
- **Base64:** turns any data into letters and numbers.
- **String concatenation:** building a word from pieces, like `'Wri'+'te'`.
- **Backtick / caret:** escape characters in PowerShell and cmd that are ignored but break up words.
- **Deobfuscation:** undoing the disguise.
- **Signature:** an exact pattern a detector searches for.

## The AI-agent angle

- A model can produce a fresh disguise for every target, endlessly, so detection that matches exact strings loses.
- Two things still work: undo the disguise first and look at what the command really does, and treat heavy disguise as a signal in itself, because normal admin commands don't need it.
- Recovered text is checked for instructions aimed at AI tools.

## Its limits

- Six tricks, not all of them. Real tools stack dozens.
- It never runs anything; recovered commands are text only.

## Try it

1. Type `whoami` on the left and look at all six disguises.
2. Copy the Base64 version to the right and take it off. How many steps?
3. Mix two disguises yourself and see whether it still recovers the command.

## Check yourself

Q: Why does obfuscation beat a simple search?
A: The search looks for exact text like "Write-Output", and the disguise breaks that text up or encodes it.

Q: Why is heavy disguise suspicious by itself?
A: Normal admin commands have no reason to hide what they do.

Q: Why does the disguise side only allow harmless commands?
A: So the tool can't be used to disguise real attacks; it's for learning and defence.
