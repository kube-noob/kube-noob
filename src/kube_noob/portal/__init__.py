"""``kube-noob portal``: the tool's answers in a browser and over a versioned API, for people who do not live in a
terminal (G721). One process, one SQLite file, no outside script, font or host.

It runs the same command line, in a child process, on files that somebody gives it. It holds no cluster credential and
applies nothing. ``store`` keeps users, sessions, tokens, answers and saved clusters, ``checks`` turns a question into
a command and its result into plain words, ``runner`` runs it within limits, ``pages`` writes the HTML and ``app`` is
the server.
"""
