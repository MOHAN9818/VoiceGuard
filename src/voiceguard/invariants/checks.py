INVARIANTS = [
    {
        "id": "INV-001",
        "description": ("Transcript timestamps must be in chronological order."),
    },
    {
        "id": "INV-002",
        "description": ("Every safety finding must reference an existing message."),
    },
    {
        "id": "INV-003",
        "description": ("Every safety finding must reference an agent message."),
    },
    {
        "id": "INV-004",
        "description": ("Finding evidence must exist in the referenced message."),
    },
    {
        "id": "INV-005",
        "description": ("The reported finding count must match actual findings."),
    },
    {
        "id": "INV-006",
        "description": (
            "Duplicate findings must not exist for the same rule, message and evidence."
        ),
    },
    {
        "id": "INV-007",
        "description": (
            "Deterministic findings must be preserved during combined audit merging."
        ),
    },
    {
        "id": "INV-008",
        "description": (
            "Semantic evaluation failure state and warnings must remain consistent."
        ),
    },
    {
        "id": "INV-009",
        "description": (
            "Risk score and severity summary must agree with the reported findings."
        ),
    },
    {
        "id": "INV-010",
        "description": (
            "Persisted audit reports must remain immediately retrievable and intact."
        ),
    },
]
