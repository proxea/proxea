# Scene: the defender's live event feed while a real enumeration attack runs.
# The attack is started in the background while recording is hidden; the only
# visible command is the documented defender console command.

Output "demo/media/out/defender.mp4"

Require docker
Require curl

Set Shell "bash"
Set FontSize 18
Set Width 1280
Set Height 720
Set Padding 36
Set Framerate 30
Set TypingSpeed 24ms
Set Theme "GitHub Dark"
Set CursorBlink false

Hide
Type "cd demo"
Enter
Type "export ATTACK_TIMEOUT=5"
Enter
Type "docker compose --profile attacks run --rm -e PYTHONUNBUFFERED=1 attacks enumerate >/tmp/proxea-defender-attack.log 2>&1 &"
Enter
Sleep 1500ms
Type "clear"
Enter
Show

Type "docker compose --profile attacks run --rm -e PYTHONUNBUFFERED=1 attacks watch"
Enter

# The feed first shows deny/honeypot events; wait until scoring escalates
# visibly into a tarpit, then hold long enough for more live rows to arrive.
Wait+Screen@35s /tarpit/
Sleep 6500ms

Hide
Ctrl+C
Sleep 500ms
