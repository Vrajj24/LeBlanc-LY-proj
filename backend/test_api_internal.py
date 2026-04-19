import app
with app.app.test_client() as c:
    rv = c.post('/api/compare', json={'prompt': 'hello'})
    print(rv.status_code)
    print(rv.get_json() if rv.status_code == 200 else rv.data)
