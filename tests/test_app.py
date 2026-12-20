import os
os.environ['DATABASE_URL']='sqlite:///test-sentinel.db'
os.environ['MONITOR_WORKER']='0'
from fastapi.testclient import TestClient
from app import app, Base, engine, validate_url, run_check
import pytest, asyncio
@pytest.fixture
def client():
    Base.metadata.drop_all(engine)
    with TestClient(app) as c: yield c
    Base.metadata.drop_all(engine)
def account(c,email='a@example.com'):
    data={'email':email,'password':'long-test-password'}
    assert c.post('/api/register',json=data).status_code==200
    assert c.post('/api/login',json=data).status_code==200
def test_auth(client):
    assert client.get('/api/monitors').status_code==401
    account(client)
    assert client.get('/api/monitors').json()==[]
    assert client.post('/api/logout').status_code==200
    assert client.get('/api/monitors').status_code==401
def test_monitor_and_incident(client,monkeypatch):
    account(client)
    mid=client.post('/api/monitors',json={'name':'Example','url':'https://example.com','public':True}).json()['id']
    async def fail(url): return False,12,'HTTP 503'
    monkeypatch.setattr('app.probe',fail)
    asyncio.run(run_check(mid,'https://example.com'))
    assert client.get('/api/incidents').json()[0]['closed'] is None
    async def ok(url): return True,15,'HTTP 200'
    monkeypatch.setattr('app.probe',ok)
    asyncio.run(run_check(mid,'https://example.com'))
    assert client.get('/api/incidents').json()[0]['closed'] is not None
    assert client.get(f'/api/status/{mid}').json()['uptime']==50
    client.post('/api/logout'); account(client,'b@example.com')
    assert client.delete(f'/api/monitors/{mid}').status_code==404
    assert client.get('/api/monitors').json()==[]
def test_invalid_url():
    with pytest.raises(ValueError): validate_url('file:///etc/passwd')
    with pytest.raises(ValueError): validate_url('https://example.com:8080')
def test_private_address():
    from app import probe
    ok,_,_=asyncio.run(probe('http://127.0.0.1'))
    assert not ok
