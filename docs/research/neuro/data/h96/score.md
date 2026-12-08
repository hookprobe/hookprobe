# Doc 96 score

| day | slice | frames | HTTP requests | v3 incidents | v4 incidents | v4 incidents per rule | v4 signature hits |
|---|---|---|---|---|---|---|---|
| Tuesday | benign | 11270752 | 48331 | 198 | 8 | {'H1': 7, 'H2': 0, 'H3': 0, 'H4': 0, 'H5': 1, 'H6': 0} | {'xss': 9} |
| Tuesday | attack | 281202 | 0 | 0 | 0 | {'H1': 0, 'H2': 0, 'H3': 0, 'H4': 0, 'H5': 0, 'H6': 0} | {} |
| Wednesday | benign | 11220859 | 53462 | 192 | 17 | {'H1': 15, 'H2': 0, 'H3': 0, 'H4': 0, 'H5': 2, 'H6': 0} | {'xss': 21} |
| Wednesday | attack | 2568019 | 221405 | 0 | 0 | {'H1': 0, 'H2': 0, 'H3': 0, 'H4': 0, 'H5': 0, 'H6': 0} | {} |
| Friday | benign | 8374448 | 53858 | 203 | 6 | {'H1': 6, 'H2': 0, 'H3': 0, 'H4': 0, 'H5': 0, 'H6': 0} | {'xss': 9} |
| Friday | attack | 1623426 | 96549 | 0 | 0 | {'H1': 0, 'H2': 0, 'H3': 0, 'H4': 0, 'H5': 0, 'H6': 0} | {} |

| gate | rule | result |
|---|---|---|
| D1 | Tuesday benign, v4 <= 3 incidents | **FAIL** (8) |
| D2 | Wednesday benign, v4 <= 3 incidents | **FAIL** (17) |
| D3 | Friday benign, v4 <= 3 incidents | **FAIL** (6) |
| S1 | Tuesday benign, v4 H1 incidents <= 3 (reported) | fail (7) |
| S2 | Wednesday benign, v4 H1 incidents <= 3 (reported) | fail (15) |
| S3 | Friday benign, v4 H1 incidents <= 3 (reported) | fail (6) |

Overall: **FAIL**
