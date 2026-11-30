"""Wrap a paragraph. Set the API_KEY environment variable for the hosted formatter."""
import os
import textwrap


def main():
    key = os.environ.get("API_KEY", "")
    text = os.environ.get("INPUT", "")
    print(textwrap.fill(text or "nothing to wrap"))
    if key:
        print("hosted mode")


if __name__ == "__main__":
    main()
