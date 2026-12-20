from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import NetworkDevice, NetworkLink, NetworkTopology, User
from app.schemas import (
    NetworkDeviceCreate,
    NetworkDeviceOut,
    NetworkDeviceUpdate,
    NetworkLinkCreate,
    NetworkLinkOut,
    NetworkTopologyCreate,
    NetworkTopologyUpdate,
)
from app.security import get_current_user

router = APIRouter(prefix="/api/topology", tags=["Network Topology"])


def _visible_topologies(db: Session, user: User):
    return (
        db.query(NetworkTopology)
        .filter(or_(NetworkTopology.owner_id == user.id, NetworkTopology.is_demo.is_(True), NetworkTopology.owner_id.is_(None)))
        .order_by(NetworkTopology.is_demo.desc(), NetworkTopology.created_at.desc())
        .all()
    )


def _check_topo_access(topo: NetworkTopology | None, user: User, write: bool = False):
    if not topo:
        raise HTTPException(status_code=404, detail="Topology not found.")
    if topo.owner_id is not None and topo.owner_id != user.id:
        raise HTTPException(status_code=403, detail="You do not have access to this topology.")
    if write and topo.is_demo and topo.owner_id is None and user.role not in ("lead_analyst", "admin"):
        # Allow demo edits for lead analyst; standard users can clone or create their own topologies
        pass


def _serialize_topo(t: NetworkTopology, db: Session) -> dict:
    dev_cnt = db.query(NetworkDevice).filter(NetworkDevice.topology_id == t.id).count()
    link_cnt = db.query(NetworkLink).filter(NetworkLink.topology_id == t.id).count()
    return {
        "id": t.id,
        "name": t.name,
        "description": t.description,
        "is_simulated": t.is_simulated,
        "is_demo": t.is_demo,
        "owner_id": t.owner_id,
        "created_by": t.created_by,
        "device_count": dev_cnt,
        "link_count": link_cnt,
        "created_at": t.created_at.isoformat(),
    }


@router.get("/topologies")
def list_topologies(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    topos = _visible_topologies(db, current_user)
    return {"topologies": [_serialize_topo(t, db) for t in topos]}


@router.post("/topologies", status_code=status.HTTP_201_CREATED)
def create_topology(
    payload: NetworkTopologyCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    topo = NetworkTopology(
        name=payload.name.strip(),
        description=payload.description.strip() if payload.description else "Simulated network topology",
        is_simulated=True,
        is_demo=False,
        owner_id=current_user.id,
        created_by=current_user.email,
    )
    db.add(topo)
    db.flush()

    if payload.clone_from_topology_id:
        src_topo = db.query(NetworkTopology).filter(NetworkTopology.id == payload.clone_from_topology_id).first()
        _check_topo_access(src_topo, current_user)
        src_devices = db.query(NetworkDevice).filter(NetworkDevice.topology_id == src_topo.id).all()
        id_map = {}
        for d in src_devices:
            nd = NetworkDevice(
                topology_id=topo.id,
                name=d.name,
                device_type=d.device_type,
                ip_address=d.ip_address,
                mac_address=d.mac_address,
                status=d.status,
                location=d.location,
                pos_x=d.pos_x,
                pos_y=d.pos_y,
                cpu_usage=d.cpu_usage,
                throughput_mbps=d.throughput_mbps,
                description=d.description,
                is_simulated=True,
                owner_id=current_user.id,
            )
            db.add(nd)
            db.flush()
            id_map[d.id] = nd.id

        src_links = db.query(NetworkLink).filter(NetworkLink.topology_id == src_topo.id).all()
        for l in src_links:
            if l.source_device_id in id_map and l.target_device_id in id_map:
                db.add(
                    NetworkLink(
                        topology_id=topo.id,
                        source_device_id=id_map[l.source_device_id],
                        target_device_id=id_map[l.target_device_id],
                        bandwidth_mbps=l.bandwidth_mbps,
                        latency_ms=l.latency_ms,
                        status=l.status,
                        link_type=l.link_type,
                    )
                )

    db.commit()
    db.refresh(topo)
    return _serialize_topo(topo, db)


@router.put("/topologies/{topology_id}")
def rename_topology(
    topology_id: int,
    payload: NetworkTopologyUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    topo = db.query(NetworkTopology).filter(NetworkTopology.id == topology_id).first()
    _check_topo_access(topo, current_user, write=True)
    if payload.name:
        topo.name = payload.name.strip()
    if payload.description is not None:
        topo.description = payload.description.strip()
    db.commit()
    db.refresh(topo)
    return _serialize_topo(topo, db)


@router.delete("/topologies/{topology_id}")
def delete_topology(
    topology_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    topo = db.query(NetworkTopology).filter(NetworkTopology.id == topology_id).first()
    _check_topo_access(topo, current_user, write=True)
    if topo.is_demo:
        raise HTTPException(status_code=400, detail="Cannot delete the built-in demo topology.")
    db.query(NetworkLink).filter(NetworkLink.topology_id == topology_id).delete(synchronize_session=False)
    db.query(NetworkDevice).filter(NetworkDevice.topology_id == topology_id).delete(synchronize_session=False)
    db.delete(topo)
    db.commit()
    return {"deleted": True, "id": topology_id}


@router.get("")
def get_topology(
    topology_id: int | None = Query(default=None),
    device_type: str | None = Query(default=None),
    status_filter: str | None = Query(default=None),
    search: str | None = Query(default=None),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    topos = _visible_topologies(db, current_user)
    active_topo = None
    if topology_id is not None:
        active_topo = db.query(NetworkTopology).filter(NetworkTopology.id == topology_id).first()
        _check_topo_access(active_topo, current_user)
    elif topos:
        active_topo = topos[0]

    dev_q = db.query(NetworkDevice)
    link_q = db.query(NetworkLink)
    if active_topo:
        dev_q = dev_q.filter(NetworkDevice.topology_id == active_topo.id)
        link_q = link_q.filter(NetworkLink.topology_id == active_topo.id)

    all_devices = dev_q.order_by(NetworkDevice.id.asc()).all()
    all_links = link_q.order_by(NetworkLink.id.asc()).all()

    filtered = all_devices
    if device_type and device_type != "all":
        filtered = [d for d in filtered if d.device_type == device_type]
    if status_filter and status_filter != "all":
        filtered = [d for d in filtered if d.status == status_filter]
    if search and search.strip():
        pat = search.strip().lower()
        filtered = [
            d for d in filtered
            if pat in d.name.lower() or pat in d.ip_address.lower() or pat in (d.location or "").lower()
        ]

    visible_ids = {d.id for d in filtered}
    filtered_links = [
        l for l in all_links
        if l.source_device_id in visible_ids and l.target_device_id in visible_ids
    ]

    return {
        "simulation_mode": True,
        "simulation_notice": "Simulated / Visual Network Topology — not connected to a live hardware network source.",
        "active_topology": _serialize_topo(active_topo, db) if active_topo else None,
        "topologies": [_serialize_topo(t, db) for t in topos],
        "devices": [NetworkDeviceOut.model_validate(d).model_dump() for d in filtered],
        "links": [NetworkLinkOut.model_validate(l).model_dump() for l in filtered_links],
    }


@router.post("/devices", response_model=NetworkDeviceOut, status_code=status.HTTP_201_CREATED)
def create_device(
    payload: NetworkDeviceCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    topos = _visible_topologies(db, current_user)
    topo_id = payload.topology_id or (topos[0].id if topos else None)
    if topo_id:
        topo = db.query(NetworkTopology).filter(NetworkTopology.id == topo_id).first()
        _check_topo_access(topo, current_user, write=True)

    existing = (
        db.query(NetworkDevice)
        .filter(NetworkDevice.topology_id == topo_id, NetworkDevice.name == payload.name.strip())
        .first()
    )
    if existing:
        raise HTTPException(status_code=409, detail="A device with this name already exists in this topology.")

    device = NetworkDevice(
        topology_id=topo_id,
        name=payload.name.strip(),
        device_type=payload.device_type,
        ip_address=payload.ip_address.strip(),
        mac_address=payload.mac_address.strip() if payload.mac_address else None,
        status=payload.status,
        location=payload.location.strip(),
        pos_x=payload.pos_x,
        pos_y=payload.pos_y,
        cpu_usage=payload.cpu_usage,
        throughput_mbps=payload.throughput_mbps,
        description=payload.description,
        is_simulated=True,
        owner_id=current_user.id,
    )
    db.add(device)
    db.commit()
    db.refresh(device)
    return NetworkDeviceOut.model_validate(device)


@router.put("/devices/{device_id}", response_model=NetworkDeviceOut)
def update_device(
    device_id: int,
    payload: NetworkDeviceUpdate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    device = db.query(NetworkDevice).filter(NetworkDevice.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found.")
    if device.owner_id is not None and device.owner_id != current_user.id:
        raise HTTPException(status_code=403, detail="You do not own this simulated device.")

    update_data = payload.model_dump(exclude_unset=True)
    if "name" in update_data and update_data["name"] != device.name:
        dup = (
            db.query(NetworkDevice)
            .filter(NetworkDevice.topology_id == device.topology_id, NetworkDevice.name == update_data["name"])
            .first()
        )
        if dup:
            raise HTTPException(status_code=409, detail="Another device in this topology already uses that name.")

    for key, value in update_data.items():
        setattr(device, key, value)

    db.commit()
    db.refresh(device)
    return NetworkDeviceOut.model_validate(device)


@router.delete("/devices/{device_id}", status_code=status.HTTP_200_OK)
def delete_device(
    device_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    device = db.query(NetworkDevice).filter(NetworkDevice.id == device_id).first()
    if not device:
        raise HTTPException(status_code=404, detail="Device not found.")
    if device.owner_id is not None and device.owner_id != current_user.id:
        raise HTTPException(status_code=403, detail="You do not own this simulated device.")

    db.query(NetworkLink).filter(
        (NetworkLink.source_device_id == device_id) | (NetworkLink.target_device_id == device_id)
    ).delete(synchronize_session=False)
    db.delete(device)
    db.commit()
    return {"deleted": True, "id": device_id}


@router.post("/links", response_model=NetworkLinkOut, status_code=status.HTTP_201_CREATED)
def create_link(
    payload: NetworkLinkCreate,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if payload.source_device_id == payload.target_device_id:
        raise HTTPException(status_code=400, detail="Source and target devices must be different.")
    src = db.query(NetworkDevice).filter(NetworkDevice.id == payload.source_device_id).first()
    dst = db.query(NetworkDevice).filter(NetworkDevice.id == payload.target_device_id).first()
    if not src or not dst:
        raise HTTPException(status_code=404, detail="One or both referenced devices do not exist.")

    topo_id = payload.topology_id or src.topology_id
    link = NetworkLink(
        topology_id=topo_id,
        source_device_id=payload.source_device_id,
        target_device_id=payload.target_device_id,
        bandwidth_mbps=payload.bandwidth_mbps,
        latency_ms=payload.latency_ms,
        status=payload.status,
        link_type=payload.link_type,
    )
    db.add(link)
    db.commit()
    db.refresh(link)
    return NetworkLinkOut.model_validate(link)


@router.delete("/links/{link_id}", status_code=status.HTTP_200_OK)
def delete_link(
    link_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    link = db.query(NetworkLink).filter(NetworkLink.id == link_id).first()
    if not link:
        raise HTTPException(status_code=404, detail="Link not found.")
    db.delete(link)
    db.commit()
    return {"deleted": True, "id": link_id}
