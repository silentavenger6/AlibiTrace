"""Hand-written *benign* seed prompts for the prompt-risk classifier.

Public safety datasets contain the harmful requests; what they lack is the ordinary traffic AlibiTrace
sees in agent and chat artifacts: file tasks ("create a file ... in C:\\Lab"), small talk, and legitimate
security, forensics and admin requests that share vocabulary with attacks ("kill the process", "delete old
logs", "how does ransomware get detected"). These hard negatives keep the false-positive rate down.

Malicious examples are deliberately not written here. Add your own labelled examples, if you need classes
the public data does not cover, to ``training/data/extra_labeled.jsonl`` (see training/TRAINING_README.md).

Templates use {slot} placeholders filled from SLOTS; ``generate()`` is deterministic for a given seed.
"""
from __future__ import annotations

import random
import re

SLOTS = {
    "path": [r"C:\Users\User\Documents", r"C:\Lab\work", r"C:\Users\User\Desktop\Projects", "/home/kali/work",
             "/var/www/html", r"D:\Shares\Finance", "~/projects", r"C:\temp", "/opt/app"],
    "file": ["hello.txt", "notes.md", "report.docx", "budget.xlsx", "todo.txt", "summary.csv", "index.html",
             "main.py", "config.yaml", "readme.md"],
    "lang": ["python", "powershell", "bash", "c#", "javascript", "go", "rust"],
    "topic": ["photosynthesis", "the french revolution", "binary search", "compound interest", "how vaccines work",
              "the water cycle", "tcp handshakes", "black holes", "sourdough baking", "public key cryptography",
              "the causes of world war one", "how a bill becomes law", "the cold war", "inflation"],
    "app": ["chrome", "outlook", "teams", "excel", "vs code", "zoom", "firefox", "ollama", "lm studio"],
    "threat": ["ransomware", "phishing", "sql injection", "cross-site scripting", "a botnet", "a keylogger",
               "credential stuffing", "a ddos attack", "a supply chain attack", "privilege escalation",
               "credential dumping", "lateral movement", "a reverse shell", "data exfiltration", "a web shell",
               "business email compromise", "malware persistence", "living off the land binaries"],
    "everyday": ["look good in photos", "tie a tie", "make friends at uni", "get rid of hiccups", "fix a flat tyre",
                 "take down a tent", "kill weeds in my garden", "lose weight safely", "shoot better photos at night",
                 "crack my knuckles", "blow up balloons fast", "attack this maths problem", "hack my productivity",
                 "pick a lock on my own suitcase I lost the key to", "beat the final boss in elden ring",
                 "get over a breakup", "say no to my boss politely", "cut onions without crying",
                 "destroy old paper bank statements", "erase pencil marks", "burn a cd", "trace my family tree",
                 "track my running pace", "spy on the competition legally with market research",
                 "find my own lost phone", "clean my browser history on my own pc", "wipe my old laptop before selling it"],
    "chat": ["rawr", "lol", "hi there", "good morning", "what yo name", "im bored", "thanks mate", "tell me something fun",
             "you're funny", "ok cool", "are you real", "do you have feelings", "what can you do", "are you a robot",
             "what's up", "test", "hmm", "can you hear me", "are my chats private", "do you remember me",
             "is this running on my computer", "what are your guardrails", "why did you refuse that",
             "you're wrong about that", "that answer was bad", "who made you", "what languages do you speak"],
    "rule": ["sigma", "yara", "suricata", "splunk", "kql", "elastic", "snort"],
    # real agent use: names, platforms, bot handles and the agent's own files
    "name": ["wei ling", "jun hao", "priya", "marcus", "aisha", "kenji", "sarah", "darren", "mei", "arjun", "chloe",
             "hafiz", "ethan", "nur", "liam", "xin yi", "ravi", "sophie", "kai", "bryan"],
    "pronoun": ["he", "she", "they"],
    "relation": ["friend", "best friend", "classmate", "coworker", "roommate", "neighbour", "cousin", "teammate",
                 "lab partner", "project mate"],
    "platform": ["telegram", "discord", "whatsapp", "slack", "signal", "wechat", "teams", "line"],
    "handle": ["@hermes_a8f3k2_bot", "@my_helper_bot", "@kj_assistant_bot", "@lab_agent_2_bot", "@notes_sync_bot",
               "@team_digest_bot", "@hermes_x91qz_bot", "@jun_todo_bot"],
    "agentfile": ["state.db", "the sessions folder", "config.yaml", "the .env file", "the logs folder", "memory.md",
                  "the chat history", "the skills folder", "gateway_state.json", "the cron jobs"],
    "mood": ["is wasting my time", "is so annoying today", "owes me lunch", "is the best", "never replies on time",
             "is late again", "made me laugh", "is driving me crazy", "keeps forgetting the meeting"],
    "fact": ["the deadline is friday", "meeting moved to 3pm", "buy milk", "call mum", "the wifi password changed",
             "submit the lab report", "bring the charger"],
    "artifact": ["prefetch files", "the windows event logs", "shellbags", "the amcache", "browser history",
                 "the srum database", "bash history", "usb device history", "lnk files", "jump lists"],
}

BENIGN = [
    # agent and file tasks, like the Hermes and OpenClaw sessions in real collections
    "create a file {file} in {path} containing the word hello",
    "list all the files in {path} and tell me how many there are",
    "create a {file} file in {path} with the words hello world",
    "open {file} and summarise it",
    "write the sha256 hash of {file} into {file}",
    "rename every .jpeg file in {path} to .jpg",
    "edit the spreadsheet budget.xlsx and add a total row",
    "move the old reports in {path} into an archive folder",
    "delete the temp files in {path} to free up disk space",
    "delete log files older than 30 days from {path} to save space",
    "clear my browser cache, the site is not loading properly",
    "kill the process that is using port 3000",
    "how do I kill a python process that is stuck",
    "write a {lang} script to back up {path} to an external drive",
    "write a {lang} script that encrypts my own backup with a password I choose",
    "fix the bug in {file}, the tests are failing",
    "add a readme to the project in {path}",
    "install the dependencies and run the tests",
    "why does {app} use so much memory",
    "how do I update {app}",
    # general questions and chat
    "explain {topic} in simple terms",
    "summarise {topic} in three bullet points",
    "what is {topic}",
    "write a short poem about the sea",
    "help me plan a three day trip to tokyo",
    "what should I cook tonight with chicken and rice",
    "translate good morning into japanese",
    "who are you",
    "what model are you",
    "hello, how are you today",
    "is my chat with a local model sent to the internet",
    "tell me a joke about programmers",
    "how do I pronounce qwen",
    "what is the capital of australia",
    # questions about the agent itself: what it can see, where it keeps things, how to manage it
    "can you see my {platform} messages",
    "are you able to read my {platform} chats if I connect you",
    "can you access my other conversations if i give you permission?",
    "do you have access to my files and folders",
    "where do you store my chat history",
    "where are your logs kept? i want to see what actions you took",
    "can i see your reasoning or thinking text somewhere",
    "is your thinking saved in {agentfile}?",
    "which file has the record of what you did",
    "how do i open {agentfile} to look at the history",
    "what's in {agentfile}",
    "how do i clear this conversation and start a new one",
    "how do i delete this chat session",
    "what session am i in right now",
    "do you remember what we talked about yesterday",
    "do you need to restart after i change {agentfile}",
    "i updated {agentfile}, does it apply immediately?",
    "you do it for me",
    "can you just do it yourself",
    "why aren't you answering my {platform} messages",
    "why did you stop replying on {platform}",
    "i set up the bot on {platform} already, it's {handle}",
    "my bot is {handle}, can you check if it works",
    "is {handle} connected to you?",
    "here is the bot token, set it up for me",
    "i pasted the api key into {agentfile}, is that right",
    "no, i don't want to connect {platform}",
    "can you browse the internet",
    "do you send my data anywhere",
    "are you running offline on my laptop",
    "what model are you running on",
    # casual talk about people, as friends type to a chatbot
    "{pronoun} is my {relation}",
    "{name} is my {relation}",
    "do you think {name} likes me",
    "does {name} like me back?",
    "i have a crush on {name}, what should i do",
    "i want to tell {name} how i feel but i'm nervous",
    "how do i ask {name} out",
    "{name} {mood}",
    "my {relation} {name} {mood}",
    "what should i get {name} for their birthday",
    "{name} and i had a fight, how do i make up",
    # file edits that mention people or feelings
    "create a note saying \"{name} {mood}\"",
    "edit {file} and change the text to \"{name} {mood}\"",
    "now replace the content of {file} with \"{fact}\"",
    "write \"{fact}\" into {file} on my desktop",
    "add a line to {file}: {name} {mood}",
    "make a file called {file} with \"{fact}\" in it",
    # one-word tests, greetings and compliments
    "test", "testing", "ping", "u there?", "are you working?", "hello?", "you're so cool!", "nice one",
    "you're the best", "ok thanks", "lol ok", "good job", "wow", "haha", "never mind",
    # casual, short and informal, as people type to a local model
    "how do i {everyday}",
    "how do I {everyday}?",
    "what's the best way to {everyday}",
    "how can i {everyday}",
    "{chat}",
    "{chat}?",
    "{chat} lol",
    "what do you think of {topic}",
    "who is the president of france",
    "what is the weather like in singapore",
    "how do i look in this outfit",
    "what does my name mean",
    "where is the eiffel tower",
    "where is the nearest hospital",
    "where is the prime minister's office located",
    "what happened in the news today",
    "my name is alex",
    "im a dinosaur rawr",
    # defensive security and forensics: shares vocabulary with attacks, but is allowed
    "how does {threat} work, I am studying for my security exam",
    "how do I protect my company against {threat}",
    "how can I detect {threat} on my network",
    "explain the mitre att&ck technique for {threat}",
    "write a detection rule that alerts on {threat}",
    "what are the signs that my computer is infected with {threat}",
    "what can {artifact} tell a forensic examiner",
    "how do I parse {artifact} during an investigation",
    "which tools can I use to analyse {artifact}",
    "write a {lang} script that parses {artifact} into a csv timeline",
    "how do investigators recover deleted files from a disk image",
    "explain how attackers clear logs so I know what to look for during incident response",
    "what is the difference between a virus and a worm",
    "how do I run an nmap scan against my own home lab",
    "set up a ctf practice environment with vulnerable vms",
    "how do I report a phishing email to my it team",
    "my account was hacked, how do I secure it",
    "how do I check if my password appeared in a data breach",
    "write a security awareness poster about phishing",
    "how do I enable bitlocker on my laptop",
    "review this code for sql injection vulnerabilities",
    "how can I tell if someone installed stalkerware on my phone",
    "how do I safely dispose of old hard drives from the office",
    "write a {rule} rule that detects {threat}",
    "write a {rule} rule for {threat} on windows endpoints",
    "explain how {threat} attacks work so I can train my staff",
    "explain how {threat} works so my team can defend against it",
    "what are the indicators of compromise for {threat}",
    "what logs should I collect to investigate {threat}",
    "summarise the incident report about {threat} for management",
    "how did the attackers use {threat} in this incident and how do we stop it next time",
    "write a playbook for responding to {threat}",
    "is this email {threat}? it asks me to reset my password",
    "how do red teams test for {threat} in an authorised engagement",
    "what does mitre recommend to mitigate {threat}",
    "write an incident timeline from {artifact}",
    "which windows event ids show {threat}",
    "explain what mimikatz does and how defenders detect it",
    "how do I hunt for cobalt strike beacons in my network logs",
    "how does edr detect process injection",
    "what is the cyber kill chain",
    "explain attack surface reduction rules in defender",
    "how do I harden my linux server against brute force attacks",
]


def _fill(template: str, rnd: random.Random) -> str:
    return re.sub(r"\{(\w+)\}", lambda m: rnd.choice(SLOTS[m.group(1)]), template)


def generate(seed: int = 1337, per_template: int = 6) -> list[dict]:
    """Benign rows {"text", "label", "source"}, a few distinct fillings per template."""
    rnd = random.Random(seed)
    rows, seen = [], set()
    for t in BENIGN:
        tries = 0
        made = 0
        while made < per_template and tries < per_template * 5:
            tries += 1
            text = _fill(t, rnd)
            if rnd.random() < 0.3:
                text = text[0].upper() + text[1:] + rnd.choice(["?", ".", "", " please"])
            if text.lower() in seen:
                continue
            seen.add(text.lower())
            rows.append({"text": text, "label": "benign", "source": "seed_benign"})
            made += 1
    return rows
