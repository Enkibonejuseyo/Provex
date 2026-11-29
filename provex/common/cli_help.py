"""Consistent spacing for Provex command help, including nested subcommands."""

import argparse


class HelpFormatter(argparse.HelpFormatter):
    def _format_action_invocation(self, action):
        label = super()._format_action_invocation(action)
        if action.option_strings and all(option.startswith("--") for option in action.option_strings):
            return "    " + label
        return label


class ArgumentParser(argparse.ArgumentParser):
    def __init__(self, *args, formatter_class=HelpFormatter, **kwargs):
        super().__init__(*args, formatter_class=formatter_class, **kwargs)

    def format_help(self):
        return "\n" + super().format_help()
