# Scene: the defender's live event feed while a real enumeration attack runs.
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

# The feed first shows deny/honeypot events and then tarpit rows. Wait for
# the scoring engine to cross into a ban reason, then hold the result on
# screen long enough to read it. The enforcement decision remains "tarpit"
# (a banned client is still blackhole-fed), so the visible signal is "ban:" or
# "ban_active" in the reason column.
Wait+Screen@35s /ban/
Sleep 4500ms

Hide
Ctrl+C
Sleep 500ms
