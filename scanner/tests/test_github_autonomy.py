from prism_scanner import github


class Fake:
    def __init__(self, fail_graphql=False):
        self.calls = []
        self.fail = fail_graphql

    def get(self, url, **kw):
        self.calls.append(("GET", url, kw.get("json")))
        return Resp({"node_id": "PR_abc"})

    def post(self, url, **kw):
        self.calls.append(("POST", url, kw.get("json")))
        if url.endswith("/graphql"):
            return Resp({"errors": [{"message": "Auto merge is not allowed for this repository"}]} if self.fail else {"data": {}})
        return Resp({})


class Resp:
    def __init__(self, data):
        self.data = data

    def raise_for_status(self):
        pass

    def json(self):
        return self.data


def test_merge_switches_on_githubs_auto_merge_and_never_merges_directly():
    f = Fake()
    assert github.enable_auto_merge("t", "acme/app", 7, client=f) is None
    gql = [c for c in f.calls if c[1].endswith("/graphql")]
    assert gql and "enablePullRequestAutoMerge" in gql[0][2]["query"] and gql[0][2]["variables"]["id"] == "PR_abc"
    assert not any("/merge" in c[1] for c in f.calls)


def test_when_auto_merge_is_off_in_the_repository_it_says_why():
    err = github.enable_auto_merge("t", "acme/app", 7, client=Fake(fail_graphql=True))
    assert "Auto merge is not allowed" in err


def test_needs_a_person_requests_the_chosen_reviewers():
    f = Fake()
    github.request_reviewers("t", "acme/app", 7, ["octo", "bad name!"], client=f)
    assert f.calls == [("POST", "https://api.github.com/repos/acme/app/pulls/7/requested_reviewers", {"reviewers": ["octo"]})]
    f2 = Fake()
    github.request_reviewers("t", "acme/app", 7, [], client=f2)
    assert f2.calls == []
