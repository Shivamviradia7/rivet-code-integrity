"""Small benchmark fixture. Input contract: a list of integer product IDs."""


def count_collisions(values: list[int]) -> int:
    count = 0
    for left in values:
        for right in values:
            if left == right:
                count += 1
    return count
