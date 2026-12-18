def handle(route, data, reply):
    if len(data) > len(reply):
        return -1
    for i in range(len(data)):
        c = data[i]
        reply[i] = c - 32 if 97 <= c <= 122 else c
    return len(data)
