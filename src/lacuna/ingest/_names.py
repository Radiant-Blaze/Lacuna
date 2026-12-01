def channel_slug(name: str) -> str:
    slug = "".join(char.lower() if char.isascii() and char.isalnum() else "_" for char in name)
    collapsed: list[str] = []
    previous_underscore = False
    for char in slug:
        if char == "_":
            if not previous_underscore:
                collapsed.append(char)
            previous_underscore = True
        else:
            collapsed.append(char)
            previous_underscore = False
    return "".join(collapsed).strip("_")
