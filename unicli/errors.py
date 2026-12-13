"""Errors shared by the controller core and the device drivers."""


class APIError(Exception):
    """A request that cannot be carried out; the message is for the user."""
