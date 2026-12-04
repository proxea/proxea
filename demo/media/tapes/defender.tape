# Scene: the defender's live events/bans feed while a real enumeration attack runs.
# The attack is started in the background while recording is hidden; the only
# visible command is the documented defender console command.

Output "demo/media/out/defender.mp4"

Require docker
Require curl

Set Shell "bash"
Set FontSize 17
Set Width 1280
Set Height 720
Set Padding 32
Set Framerate 30
Set TypingSpeed 24ms
Set Theme "GitHub Dark"
Set CursorBlink false

Hide
Type "cd demo"
Enter
Type "export ATTACK_TIMEOUT=5"
Enter
Type "docker compose --profile attacks run --rm attacks enumerate >/tmp/proxea-defender-attack.log 2>&1 < /dev/null &"
Enter
Sleep 1500ms
Type "clear"
Enter
Show

Type "docker compose --profile attacks run --rm attacks watch"
Enter

# The feed first shows deny/honeypot request events and then tarpit rows.
# watch.py merges control-plane ban records into the same tail, so wait for
# the visible ban row and hold it on screen long enough to read.
# Match the ban record itself: a bare /ban/ would match the "bans" header,
# while the decision column adds padding before the score field.
Wait+Screen@35s /ban +score=/
Sleep 4500ms

Hide
Ctrl+C
Sleep 500ms
