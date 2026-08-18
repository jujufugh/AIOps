"""Versioned local registry for every normative PRD03 signal adapter."""
from __future__ import annotations
from dataclasses import dataclass

NORMATIVE_SIGNAL_IDS=("listener_connection","client_listener_down","scan_listener_down","ora_00600","ora_07445","archiver_fra","database_hang","enqueue_tx","enqueue_tm","sql_wait","resource_limit","data_guard","rac_crs","exadata_component")
@dataclass(frozen=True)
class IncidentSignal:
    signal_id:str;version:str;query_or_filter:str;required_dimensions:tuple[str,...];correlation_identity:str;suppression_rule:str;window_or_baseline:str;recovery_evidence:str
def default_signal_catalog()->dict[str,IncidentSignal]:
    # Adapter names are logical/versioned; no query is executed from this registry.
    rows={
      "listener_connection":("LA_DB_CONNECTION_ERRORS","databaseId,listenerName,serviceName,errorCode","databaseId+listener+service+error","exact change scope","5m and 7d baseline","listener, registration, probe, 5m quiet"),
      "client_listener_down":("AVAILABILITY.DB_GUEST.CLIENT_LISTENER.DOWN","dbSystemId,nodeId,listenerName,eventID","dbSystemId+node+listener","exact maintenance scope","event-time watermark","cleared, listener, probe"),
      "scan_listener_down":("AVAILABILITY.DB_CLUSTER.SCAN_LISTENER.DOWN","clusterId,scanName,listenerName,nodeId","clusterId+scan+listener","exact CRS scope","10m topology","all listeners, probe, 5m quiet"),
      "ora_00600":("LA_DB_INTERNAL_ERROR","databaseId,argumentSignature,incidentId,traceFile","databaseId+argument+trace","test or exact maintenance","30m grouping","health, workload, retained ADR"),
      "ora_07445":("LA_DB_EXCEPTION","databaseId,signalFunction,argumentSignature,traceFile","databaseId+function+argument","test or exact maintenance","30m grouping","health, no repeat, retained trace"),
      "archiver_fra":("LA_DB_ARCHIVE_ERRORS","databaseId,destinationId,fraUsage,redoRate","databaseId+cdb+destination","exact archive change","5m and 7d baseline","destinations, redo, FRA, 5m quiet"),
      "database_hang":("HEALTH.DB_CLUSTER.CDB.DATABASE_HANG","databaseId,cdbName,instance,probeName","databaseId+cdb+window","exact shutdown scope","5m current and 15m pre-event","health, probe, blockers, 5m stable"),
      "enqueue_tx":("DBM_BLOCKING_TX","databaseId,blockingSession,blockedSession,objectId","databaseId+blocking+object+TX","exact batch scope","5m and 7d baseline","chain clear, probe, no replacement wait"),
      "enqueue_tm":("DBM_BLOCKING_TM","databaseId,blockingSession,objectId,sqlId","databaseId+object+blocking+TM","exact DDL scope","5m and 7d baseline","chain clear, probe, 5m stable"),
      "sql_wait":("DBM_WAIT_PROFILE","databaseId,waitClass,sqlId,objectId","databaseId+wait+sql+object","exact workload scope","consecutive 5m and 7d baseline","wait, DBWR, I/O, impact recover"),
      "resource_limit":("DBM_RESOURCE_LIMITS","databaseId,instance,resourceName,serviceName","databaseId+instance+resource+service","exact capacity test","consecutive 5m","utilization, probes, 5m quiet"),
      "data_guard":("DBM_DG_STATUS","primaryDatabaseId,standbyDatabaseId,destinationId","primary+standby+destination","exact role-change scope","5m and 7d baseline","transport, apply, redo, role"),
      "rac_crs":("LA_RAC_CRS","clusterId,nodeId,instance,crsResource,serviceName","cluster+node+CRS+service","exact rolling maintenance","10m topology and 5m health","CRS, service, probe, 5m stable"),
      "exadata_component":("LA_ASM_ALERT","dbSystemId,clusterId,nodeId,cellId,diskGroup","dbSystem+component+signature","exact component maintenance","15m correlation and 7d baseline","ASM, CRS, cell, I/O, 5m coverage"),}
    return {key:IncidentSignal(key,"1.0",value[0],tuple(value[1].split(",")),value[2],value[3],value[4],value[5]) for key,value in rows.items()}
