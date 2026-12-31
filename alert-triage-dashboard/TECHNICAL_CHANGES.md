# What changed in version 2

| Area | Before | After | Why |
|---|---|---|---|
| Severity, measured with the current demo values | About 76% High, 24% Medium, 0% Low | About 30% High, 37% Medium, 33% Low | A queue where everything is urgent can't be prioritized |
| Rules | First match hid the rest | Every rule runs, and extra signals are listed on the alert | Several signals on one transfer is stronger evidence |
| Alert IDs | Random four-digit numbers that could collide and crash an insert | Assigned by the database and never reused | An ID quoted in a case note must always mean the same alert |
| Changing data | Plain links (GET) | POST only, with a fixed list of allowed actions | A crawler or prefetch could trigger a link |
| Debug mode | On by default | Off unless `FLASK_DEBUG=1` | Flask's debugger allows code execution in the browser |
| Database writes | One connection per alert | One connection and commit per batch | Fewer writes, and a batch is saved together |
| Timestamps | Local time | UTC | One clock for every region |

If you ran version 1, delete `fraudetective.db` first, because the table changed.
