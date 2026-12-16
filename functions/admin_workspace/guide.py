import re
from dataclasses import dataclass, field


@dataclass
class Question:
    title: str
    answer: list[str | list[str]] = field(default_factory=list)


@dataclass
class Topic:
    title: str
    questions: list[Question] = field(default_factory=list)


@dataclass
class Guide:
    title: str = "Guide för adminpanelen"
    intro: list[str] = field(default_factory=list)
    topics: list[Topic] = field(default_factory=list)


def parse_guide(content: str) -> Guide:
    # Läs bara guidens rubriker, stycken och numrerade steg. Jinja hanterar all HTML.
    guide = Guide()
    question = None
    for block in re.split(r"\n[ \t]*\n", content):
        text = block.strip()
        if not text or text.startswith("<!--"):
            continue
        if text.startswith("# "):
            guide.title = text[2:].strip()
        elif text.startswith("## "):
            guide.topics.append(Topic(text[3:].strip()))
            question = None
        elif text.startswith("### ") and guide.topics:
            question = Question(text[4:].strip())
            guide.topics[-1].questions.append(question)
        elif question is None:
            guide.intro.append(text)
        elif text.startswith("1. "):
            steps = re.split(r"^\d+\.\s+", text, flags=re.MULTILINE)
            question.answer.append([step.strip() for step in steps if step.strip()])
        else:
            question.answer.append(text)
    return guide


# Copyright (c) Liam Suorsa and Mika Suorsa
