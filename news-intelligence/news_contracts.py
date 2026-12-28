"""Canonical news contracts (implementation pending)."""


class NewsContractError(ValueError):
    """Raised when a news or calendar record violates its contract."""


def validate_news_source(record):
    raise NotImplementedError("news source contract is not implemented")


def validate_news_sources(records):
    raise NotImplementedError("news source collection contract is not implemented")


def validate_news_article(record):
    raise NotImplementedError("news article contract is not implemented")


def validate_economic_calendar_event(record):
    raise NotImplementedError("economic calendar contract is not implemented")
