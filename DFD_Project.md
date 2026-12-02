# DFD - Cyber Threat Project

## Level 0 Context Diagram
`mermaid
graph TD
    Analyst[User / SOC Analyst]
    Windows[Windows Endpoint\nEvent Logs]
    TI[External Threat Intel\nVirusTotal/AbuseIPDB/OTX]
    System[Security Monitoring & AI Threat Analysis System]
    
    Analyst<->System
    Windows-->System
    TI-->System
    System-->Analyst
`

## Level 1 DFD
`mermaid
graph TD
    subgraph External
        Analyst[User / SOC Analyst]
        Windows[Windows Endpoint\nEvent Logs]
        TI[Threat Intel Feeds]
    end
    
    subgraph System
        Collector[Event Collector]
        Normalization[Normalization]
        Storage[(SQLite DB\nevents.db)]
        Detection[Detection Rules Engine]
        Baseline[Baseline Engine]
        Correlation[Correlation Engine]
        Scoring[Risk Scoring]
        IOC[IOC Extractor]
        TI_Enrich[TI Enrichment]
        LLM[LLM Investigator]
        Dashboard[SOC Dashboard API]
        Approval[Human Approval Workflow]
    end
    
    Windows-->|Raw Events|Collector
    Collector-->|Raw Events|Normalization
    Normalization-->|Normalized Events|Storage
    Storage-->Detection
    Storage-->Baseline
    Detection-->|Signals|Correlation
    Baseline-->|Deviations|Correlation
    Correlation-->|Incidents|Scoring
    Scoring-->|Scored Incidents|IOC
    IOC-->|Indicators|TI_Enrich
    TI-->|Intel|TI_Enrich
    TI_Enrich-->|Enriched Data|LLM
    Correlation-->|Timeline|LLM
    LLM-->|Report|Dashboard
    Dashboard<->|Configure|Detection
    Dashboard<->|Configure|Baseline
    Dashboard<->Analyst
    Analyst<->Approval
    Approval-->|Audit|Storage
`
