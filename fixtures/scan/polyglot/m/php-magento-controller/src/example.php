class Index extends \Magento\Framework\App\Action\Action { public function execute() {} }
class View extends Magento\Framework\App\Action\Action
{
    public function execute() {}
}
class Get implements \Magento\Framework\App\Action\HttpGetActionInterface { }
class List implements Magento\Framework\App\HttpGetActionInterface { }
<route url="/V1/products" method="GET">
<route url='/V1/orders/:orderId' method='POST'>
<route url="/V1/customers/me" method="PUT">
$id = $this->getRequest()->getParam('id');
$sku = $this->getRequest( )->getParam("sku");