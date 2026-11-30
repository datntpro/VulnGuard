def f(cursor, user, query):
    # ruleid: sql-injection-format
    cursor.execute(f"SELECT * FROM t WHERE n='{user}'")
    # ruleid: sql-injection-format
    cursor.execute("SELECT * FROM t WHERE n='%s'" % user)
    # ruleid: sql-injection-format
    cursor.execute("SELECT * FROM t WHERE n='{}'".format(user))
    # whole query is one interpolated variable — still injectable (was a false negative)
    # ruleid: sql-injection-format
    cursor.execute(f"{query}")
    # ok: sql-injection-format
    cursor.execute("SELECT * FROM t WHERE n=%s", (user,))
    # ok: sql-injection-format
    cursor.execute("SELECT 1")
    # constant f-string with no interpolation is not injectable (was a false positive)
    # ok: sql-injection-format
    cursor.execute(f"SELECT 1")
    # ok: sql-injection-format
    logger.info(f"query for {user}")
