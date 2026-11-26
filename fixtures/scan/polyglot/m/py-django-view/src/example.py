    path("users/", views.user_list, name="users"),
    re_path(r"^items/(?P<pk>\d+)/$", views.item_detail),
class UserListView(ListView):
class ItemDetail(DetailView):
class ProfileView(APIView):
class ArticleViewSet(ModelViewSet):
def index(request):
def detail_view(request, pk):
@csrf_exempt
@api_view(["GET", "POST"])