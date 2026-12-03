# Scene: the anti-crawler maze.
# The first curl downloads a real generated maze page; every following grep
# reads that same response body from /tmp/maze.html. No canned output.

Output "demo/media/out/maze.mp4"

Require curl

Set Shell "bash"
Set FontSize 18
Set Width 1280
Set Height 720
Set Padding 36
Set Framerate 30
Set TypingSpeed 20ms
Set Theme "GitHub Dark"
Set CursorBlink false

Hide
Type "export PS1='$ '"
Enter
Type "clear"
Enter
Show

Type "curl -s http://localhost:8080/robots.txt"
Enter
Sleep 700ms

Type `curl -s http://localhost:8080/articles/x | tee /tmp/maze.html | grep -o '<h1>[^<]*</h1>'`
Enter
Wait+Screen@8s /<h1>/
Sleep 500ms

Type `grep -o '<p>[^<]*' /tmp/maze.html | head -1 | fold -w 100 | head -8`
Enter
Sleep 800ms

Type `grep -o 'href="/articles/[^"]*"' /tmp/maze.html | head -8`
Enter
Sleep 3000ms
