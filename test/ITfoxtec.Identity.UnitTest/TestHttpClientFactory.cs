using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace ITfoxtec.Identity.UnitTest
{
    internal sealed class TestHttpClientFactory : HttpMessageHandler, IHttpClientFactory
    {
        private readonly Queue<HttpResponseMessage> responses = new();
        public List<RecordedRequest> Requests { get; } = new();

        public record RecordedRequest(HttpMethod Method, string Url, AuthenticationHeaderValue Authorization, string MediaType, string Body);

        public void EnqueueJson(string json, HttpStatusCode status = HttpStatusCode.OK)
        {
            responses.Enqueue(new HttpResponseMessage(status)
            {
                Content = new StringContent(json, Encoding.UTF8, "application/json")
            });
        }

        public HttpClient CreateClient(string name) => new HttpClient(this, disposeHandler: false);

        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            var body = request.Content == null ? null : await request.Content.ReadAsStringAsync(cancellationToken);
            Requests.Add(new RecordedRequest(request.Method, request.RequestUri.AbsoluteUri, request.Headers.Authorization,
                request.Content?.Headers.ContentType?.MediaType, body));
            return responses.Dequeue();
        }
    }
}
